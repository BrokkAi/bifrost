use super::*;
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use std::sync::atomic::Ordering;

fn python(workspace: &WorkspaceAnalyzer) -> &PythonAnalyzer {
    resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap()
}

fn workspace(fixture: &crate::inline_project::BuiltInlineTestProject) -> WorkspaceAnalyzer {
    WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.project_dyn(),
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19758: checked cold import reads included unrelated Python config inputs; #19104: point reads did too"
)]
fn import_info_read_set_is_stable_across_warm_and_config_change() {
    check_import_info_read_set(false);
    check_import_info_read_set(true);
}

fn check_import_info_read_set(checked: bool) {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/client.py", "import pkg.dep\n")
        .file("pkg/dep.py", "VALUE = 1\n")
        .build();
    let package_ws = workspace(&fixture);
    let package_analyzer = python(&package_ws);
    let package_file = fixture.file("pkg/client.py");
    let oid = package_analyzer
        .inner
        .resolve_live_oid_for_file(&package_file)
        .unwrap();
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python");
    let context = &package_analyzer.inner.store_context;
    let (packages, package_reads) = capture_query_reads(package_analyzer, || {
        context
            .store
            .hydrate_import_facts_by_key(
                &[(package_file.clone(), key)],
                &context.generations,
                package_analyzer.inner.adapter(),
            )
            .unwrap()
    });
    assert!(packages.contains_key(&package_file));
    // #19647 publishes a path-module anchor for declaration-free files, so
    // package facts read the selected module name instead of probing packaging
    // roots; its adapter test pins the zero-probe behavior. The anchor read
    // travels on the store connection, so the package path records no project
    // read: a path-absence probe here would be the stale packaging discovery.
    assert!(
        package_reads.keys().is_empty(),
        "published module anchors need no project reads: {:?}",
        package_reads.keys()
    );
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let file = fixture.file("pkg/client.py");
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let (cold, cold_reads) = capture_query_reads(analyzer, || {
        if checked {
            analyzer
                .import_info_of_checked(scope.token(), &file)
                .unwrap()
        } else {
            analyzer.import_info_of(scope.token(), &file)
        }
    });
    let (warm, warm_reads) = capture_query_reads(analyzer, || {
        if checked {
            analyzer
                .import_info_of_checked(scope.token(), &file)
                .unwrap()
        } else {
            analyzer.import_info_of(scope.token(), &file)
        }
    });
    assert!(!cold.is_empty());
    assert_eq!(cold, warm);
    assert_eq!(cold_reads.keys(), warm_reads.keys());
    assert_eq!(cold_reads.keys().len(), 1);
    assert!(matches!(&cold_reads.keys()[0], ReadKey::File { .. }));
    let digest = brokk_bifrost_analysis::analyzer::semantic::StableDigest::sha256(b"probe");
    let inputs = HeadInputs {
        models: digest,
        policy_semantic_hash: digest,
        policy_source: digest,
        configuration: digest,
        epoch: digest,
    };
    let unchanged = ChangedFacts::between(&ws, &ws);
    assert!(
        verify_read_set(
            &ws,
            &unchanged,
            &inputs,
            &warm_reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
    let config = fixture.file("pyproject.toml");
    config
        .write("[tool.setuptools.packages.find]\nwhere = [\"src\"]\n")
        .unwrap();
    let updated = ws.update(&std::collections::BTreeSet::from([config]));
    let changed = ChangedFacts::between(&ws, &updated);
    assert!(
        verify_read_set(
            &updated,
            &changed,
            &inputs,
            &cold_reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
}

#[test]
fn spelling_authority_reads_scale_with_directories() {
    use brokk_bifrost_python::source_support::PythonImportRoots;
    let mut builder = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "");
    for i in 0..80 {
        builder = builder.file(format!("src/pkg/f{i}.py"), "VALUE = 1\n");
    }
    let fixture = builder.build();
    let workspace = workspace(&fixture);
    let analyzer = python(&workspace);
    let spellings = analyzer.module_spellings();
    let roots = BuildImportRoots::new();
    let operation = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: None,
    };
    let rows = spellings
        .authority_rows_with_selection(|file| Some(operation.selection(analyzer.project(), file)));
    assert!(rows.iter().filter(|row| row.starts_with("module:")).count() >= 80);
    let fills = roots.fills.load(Ordering::Relaxed);
    assert_eq!(fills, 1, "all modules share one directory");
}

#[test]
fn roots_match_uncached_and_refresh_after_configuration_edit() {
    use brokk_bifrost_python::source_support::PythonImportRoots;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "")
        .file("src/pkg/a.py", "VALUE = 1\n")
        .file("src/pkg/b.py", "VALUE = 2\n")
        .file("src/pkg/client.py", "from pkg.a import VALUE\n")
        .file(
            "vendor/setup.py",
            "from setuptools import setup\nsetup(package_dir={'': 'lib'})\n",
        )
        .file("vendor/lib/pkg/__init__.py", "")
        .file("vendor/lib/pkg/c.py", "VALUE = 3\n")
        .build();
    let mut ws = workspace(&fixture);
    {
        let analyzer = python(&ws);
        let roots = BuildImportRoots::new();
        let cached = OperationRoots {
            analyzer,
            roots: &roots,
            prefetched: None,
        };
        let uncached = brokk_bifrost_python::source_support::UncachedImportRoots;
        for path in ["src/pkg/a.py", "src/pkg/b.py", "vendor/lib/pkg/c.py"] {
            let file = fixture.file(path);
            assert_eq!(
                cached.selection(analyzer.project(), &file),
                uncached.selection(analyzer.project(), &file)
            );
        }
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let client = fixture.file("src/pkg/client.py");
        let before = brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            analyzer,
            scope.token(),
            &client,
            &uncached,
        );
        let after = brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            analyzer,
            scope.token(),
            &client,
            &cached,
        );
        assert!(!before.is_empty());
        assert_eq!(before, after);
        assert_eq!(
            cached.selection(analyzer.project(), &fixture.file("src/pkg/a.py")),
            brokk_bifrost_python::declarations::PythonImportRootOutcome::Selected(
                brokk_bifrost_python::declarations::PythonImportRootSelection {
                    canonical: "src".into(),
                    declared: Some("src".into())
                }
            )
        );
    }
    let config = fixture.file("pyproject.toml");
    config
        .write("[tool.setuptools.packages.find]\nwhere = [\".\"]\n")
        .unwrap();
    ws = ws.update(&std::collections::BTreeSet::from([config]));
    let analyzer = python(&ws);
    let roots = BuildImportRoots::new();
    let cached = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: None,
    };
    assert_eq!(
        cached.selection(analyzer.project(), &fixture.file("src/pkg/a.py")),
        brokk_bifrost_python::declarations::PythonImportRootOutcome::Selected(
            brokk_bifrost_python::declarations::PythonImportRootSelection {
                canonical: "".into(),
                declared: Some("".into())
            }
        )
    );
}

#[test]
fn configuration_path_hits_replay_reads() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_python::declarations::PythonImportRootInputs;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "from ..hub import h0\n")
        .file("src/hub.py", "def h0(): pass\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let roots = BuildImportRoots::new();
    let inputs = RootInputs {
        analyzer,
        project: analyzer.project(),
        roots: &roots,
    };
    for path in ["src/pkg/__init__.py", "src/missing/__init__.py"] {
        let path = std::path::Path::new(path);
        let (cold, cold_reads) = capture_query_reads(analyzer, || inputs.contains(path));
        let (hit, hit_reads) = capture_query_reads(analyzer, || inputs.contains(path));
        let (direct, direct_reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_python::declarations::ProjectImportRootInputs(analyzer.project())
                .contains(path)
        });
        assert_eq!(cold, direct);
        assert_eq!(hit, direct);
        assert_eq!(cold_reads.keys(), direct_reads.keys());
        assert_eq!(hit_reads.keys(), direct_reads.keys());
        assert_eq!(cold_reads.channels(), direct_reads.channels());
        assert_eq!(hit_reads.channels(), direct_reads.channels());
    }
    for path in ["pyproject.toml", "setup.py"] {
        let path = std::path::Path::new(path);
        let (cold, cold_reads) =
            capture_query_reads(analyzer, || inputs.configuration_source(path).unwrap());
        let (hit, hit_reads) =
            capture_query_reads(analyzer, || inputs.configuration_source(path).unwrap());
        let (direct, direct_reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_python::declarations::ProjectImportRootInputs(analyzer.project())
                .configuration_source(path)
                .unwrap()
                .map(std::borrow::Cow::into_owned)
        });
        assert_eq!(cold.as_deref(), direct.as_deref());
        assert_eq!(hit.as_deref(), direct.as_deref());
        assert!(
            !direct_reads.keys().is_empty(),
            "configuration query must record {path:?}"
        );
        assert_eq!(cold_reads.keys(), direct_reads.keys());
        assert_eq!(hit_reads.keys(), direct_reads.keys());
    }
}

#[test]
fn relative_initializers_match_fresh_after_root_edits() {
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "")
        .file("src/pkg/hub.py", "def h0(): return 1\n")
        .file("src/pkg/a/__init__.py", "from ..hub import h0\n")
        .file("src/pkg/b/__init__.py", "from ..hub import h0\n")
        .file("plain/__init__.py", "")
        .file("plain/hub.py", "def h0(): return 1\n")
        .file("plain/a/__init__.py", "from ..hub import h0\n")
        .file(
            "vendor/setup.py",
            "from setuptools import setup\nsetup(packages=['pkg', 'pkg.a'], package_dir={'': 'lib'})\n",
        )
        .file("vendor/lib/pkg/__init__.py", "")
        .file("vendor/lib/pkg/hub.py", "def h0(): return 1\n")
        .file("vendor/lib/pkg/a/__init__.py", "from ..hub import h0\n")
        .build();
    let mut ws = workspace(&fixture);
    let paths = [
        "src/pkg/a/__init__.py",
        "src/pkg/b/__init__.py",
        "plain/a/__init__.py",
        "vendor/lib/pkg/a/__init__.py",
    ];
    let check = |incremental: &WorkspaceAnalyzer, src_name: &str, vendor_name: &str| {
        let fresh = workspace(&fixture);
        let left = python(incremental);
        let right = python(&fresh);
        for (path, expected) in [
            ("src/pkg/a/__init__.py", src_name),
            ("vendor/lib/pkg/a/__init__.py", vendor_name),
        ] {
            let file = fixture.file(path);
            let name =
                brokk_bifrost_python::declarations::python_module_name(left.project(), &file)
                    .unwrap();
            let fresh_name =
                brokk_bifrost_python::declarations::python_module_name(right.project(), &file)
                    .unwrap();
            assert_eq!(name, expected, "incremental module identity for {path}");
            assert_eq!(fresh_name, expected, "fresh module identity for {path}");
        }
        for path in paths {
            let file = fixture.file(path);
            let before = left.imported_code_units_of(&file);
            let after = right.imported_code_units_of(&file);
            assert_eq!(*before, *after, "{path}");
            assert!(!before.is_empty(), "relative import must resolve: {path}");
        }
        for path in ["src/pkg/hub.py", "plain/hub.py", "vendor/lib/pkg/hub.py"] {
            let file = fixture.file(path);
            assert_eq!(
                left.referencing_files_of(&file),
                right.referencing_files_of(&file),
                "{path}"
            );
        }
    };
    check(&ws, "pkg.a", "pkg.a");
    for (path, contents, src_name, vendor_name) in [
        (
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\".\"]\n",
            "src.pkg.a",
            "pkg.a",
        ),
        (
            "vendor/setup.py",
            "from setuptools import setup\nsetup(packages=['lib.pkg', 'lib.pkg.a'], package_dir={'': '.'})\n",
            "src.pkg.a",
            "lib.pkg.a",
        ),
    ] {
        let config = fixture.file(path);
        config.write(contents).unwrap();
        ws = ws.update(&std::collections::BTreeSet::from([config]));
        check(&ws, src_name, vendor_name);
    }
}

#[test]
fn cold_external_lookup_scans_with_operation_roots() {
    use brokk_bifrost_python::source_support::{PythonImportRoots, PythonSource};
    struct Uncached;
    impl PythonImportRoots for Uncached {
        fn selection(
            &self,
            _: &dyn brokk_bifrost_core::analyzer::project::Project,
            _: &ProjectFile,
        ) -> brokk_bifrost_python::declarations::PythonImportRootOutcome {
            panic!("external module has no workspace candidate")
        }
    }

    let mut builder = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "");
    for i in 0..80 {
        builder = builder.file(format!("src/pkg/f{i}.py"), "VALUE = 1\n");
    }
    let fixture = builder.build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let importer = fixture.file("src/pkg/f0.py");
    assert!(
        brokk_bifrost_python::source_support::resolve_module_code_unit_with_roots(
            analyzer,
            Some(&importer),
            "external_missing_module",
            &Uncached
        )
        .is_none()
    );
    assert!(
        !analyzer.module_spellings().authority_rows().is_empty(),
        "lookup built the workspace authority"
    );

    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let roots = BuildImportRoots::new();
    let resolver = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: None,
    };
    assert!(
        brokk_bifrost_python::source_support::resolve_module_code_unit_with_roots(
            analyzer,
            Some(&importer),
            "external_missing_module",
            &resolver
        )
        .is_none()
    );
    assert_eq!(
        roots.fills.load(Ordering::Relaxed),
        1,
        "the scan shares its caller's per-directory memo"
    );
}

#[test]
fn prefetched_path_answers_keep_per_file_receipts() {
    // #19647 publishes declaration-free initializer anchors; the test-only
    // old-root hook recreates an older projection with a prefetched anchor miss.
    if std::env::var_os("BIFROST_18986_OLD_ROOT").is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "analyzer::python::build_import_roots_tests::prefetched_path_answers_keep_per_file_receipts",
            ])
            .env("BIFROST_18986_OLD_ROOT", "1")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, LookupQuestion};
    use brokk_bifrost_python::source_support::{
        PythonImportRoots, resolve_module_code_unit_with_roots,
    };
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "from .dep import value\n")
        .file("src/pkg/dep.py", "def value(): return 1\n")
        .file("src/pkg/client.py", "from .dep import value\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let roots = BuildImportRoots::new();
    let names = [
        "pkg".to_string(),
        "pkg.dep".to_string(),
        "pkg.dep.value".to_string(),
        "pkg.absent".to_string(),
    ];
    let prefetched = analyzer.inner.prefetch_path_symbols(
        &names,
        &[fixture.file("src/pkg/client.py")],
        &brokk_bifrost_core::CancellationToken::new(),
    );
    // An unrelated language publication changes SQLite data_version, not this selection.
    analyzer
        .inner
        .store_context
        .store
        .ensure_language_epoch_values(&[("unrelated-prefetch-test".to_owned(), "v1".to_owned())])
        .unwrap();
    let point = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: None,
    };
    let batch = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: Some(&prefetched),
    };
    let importer = fixture.file("src/pkg/client.py");
    assert_eq!(
        analyzer
            .inner
            .prefetched_module_name(&prefetched, &fixture.file("src/pkg/__init__.py")),
        Some(None),
        "initializer uses root fallback on a prefetched anchor miss"
    );
    for name in &names {
        let raw = batch
            .prefetched_path_module_fqn(name)
            .expect("question must be prefetched");
        if name == "pkg.dep" {
            assert!(!raw.is_empty(), "selected module row must be used");
        }
        let (direct, before) = capture_query_reads(analyzer, || {
            resolve_module_code_unit_with_roots(analyzer, Some(&importer), name, &point)
        });
        let (cached, after) = capture_query_reads(analyzer, || {
            resolve_module_code_unit_with_roots(analyzer, Some(&importer), name, &batch)
        });
        assert_eq!(direct, cached, "{name}");
        assert_eq!(before.keys(), after.keys(), "{name}");
        assert_eq!(before.channels(), after.channels(), "{name}");
    }
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    assert!(analyzer.inner.prefetched_path_symbols_current(&prefetched));
    // A newly selected snapshot invalidates prefetch hits without making the query incomplete.
    let original = analyzer.inner.selected_workspace_snapshots();
    let mut changed = (*original).clone();
    changed.remove("python");
    analyzer
        .inner
        .relational_workspace_snapshots
        .store(Arc::new(changed));
    assert!(batch.prefetched_batch_path_module_fqn("pkg.dep").is_none());
    assert_eq!(
        resolve_module_code_unit_with_roots(analyzer, Some(&importer), "pkg.dep", &point),
        resolve_module_code_unit_with_roots(analyzer, Some(&importer), "pkg.dep", &batch),
    );
    analyzer
        .inner
        .relational_workspace_snapshots
        .store(original);
    // Compare the resolver at the same warm import-fact state.
    let _ = analyzer.import_info_of(scope.token(), &importer);
    let (direct, before) = capture_query_reads(analyzer, || {
        brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            analyzer,
            scope.token(),
            &importer,
            &point,
        )
    });
    let (cached, after) = capture_query_reads(analyzer, || {
        brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            analyzer,
            scope.token(),
            &importer,
            &batch,
        )
    });
    assert!(!direct.is_empty());
    assert_eq!(direct, cached);
    assert_eq!(before.keys(), after.keys());
    assert_eq!(before.channels(), after.channels());
    // Independently built analyzers preserve the cold import hydration path.
    let cold_ws = workspace(&fixture);
    let prefetch_ws = workspace(&fixture);
    let cold = python(&cold_ws);
    let prefetched_analyzer = python(&prefetch_ws);
    let cold_roots = BuildImportRoots::new();
    let warm_roots = BuildImportRoots::new();
    let cold_point = OperationRoots {
        analyzer: cold,
        roots: &cold_roots,
        prefetched: None,
    };
    let raw = prefetched_analyzer.inner.prefetch_path_symbols(
        &names,
        std::slice::from_ref(&importer),
        &brokk_bifrost_core::CancellationToken::new(),
    );
    let cold_batch = OperationRoots {
        analyzer: prefetched_analyzer,
        roots: &warm_roots,
        prefetched: Some(&raw),
    };
    let cold_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(cold);
    let prefetch_scope =
        brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(prefetched_analyzer);
    let (cold_result, cold_reads) = capture_query_reads(cold, || {
        brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            cold,
            cold_scope.token(),
            &importer,
            &cold_point,
        )
    });
    let (prefetch_result, prefetch_reads) = capture_query_reads(prefetched_analyzer, || {
        brokk_bifrost_python::imports::resolve_import_bindings_with_roots(
            prefetched_analyzer,
            prefetch_scope.token(),
            &importer,
            &cold_batch,
        )
    });
    assert_eq!(cold_result, prefetch_result);
    assert_eq!(cold_reads.keys(), prefetch_reads.keys());
    assert_eq!(cold_reads.channels(), prefetch_reads.channels());
    // A failed hydration records no synthetic answer digest.
    let (_, failed) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
        analyzer,
        || {
            analyzer
                .inner
                .forward_prefetched_path_module_fqn(&prefetched, "pkg.dep", &|_, _| {
                    Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                        "injected hydration failure",
                    ))
                })
        },
    );
    assert!(failed.keys().iter().any(|key| matches!(
        key,
        ReadKey::Index {
            family: IndexFamily::PathSymbol,
            ..
        }
    )));
    assert!(
        !failed.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::PathSyntheticModules,
                    ..
                },
                ..
            }
        )),
        "failed hydration must not record an answer digest"
    );
}

#[test]
fn reverse_imports_agree_with_fresh_after_dirty_add_replace_delete() {
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .with_git()
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("src/pkg/__init__.py", "from .bridge import value\n")
        .file("src/pkg/hub.py", "def value(): return 1\n")
        .file(
            "src/pkg/bridge.py",
            "from .hub import value\n__all__ = ['value']\n",
        )
        .file("src/pkg/cycle_a.py", "from .cycle_b import value\n")
        .file("src/pkg/cycle_b.py", "from .cycle_a import value\n")
        .file(
            "src/pkg/client.py",
            "from .bridge import value\nfrom .bridge import *\n",
        )
        .build();
    let mut ws = workspace(&fixture);
    let check = |incremental: &WorkspaceAnalyzer, paths: &[&str]| {
        let fresh = workspace(&fixture);
        let left = python(incremental);
        let right = python(&fresh);
        let hub = fixture.file("src/pkg/hub.py");
        assert!(
            !left.referencing_files_of(&hub).is_empty(),
            "reverse build must run"
        );
        for path in paths {
            let file = fixture.file(path);
            assert_eq!(
                *left.imported_code_units_of(&file),
                *right.imported_code_units_of(&file),
                "imports {path}"
            );
            assert_eq!(
                left.referencing_files_of(&file),
                right.referencing_files_of(&file),
                "reverse {path}"
            );
        }
    };
    let base = [
        "src/pkg/__init__.py",
        "src/pkg/hub.py",
        "src/pkg/bridge.py",
        "src/pkg/cycle_a.py",
        "src/pkg/cycle_b.py",
        "src/pkg/client.py",
    ];
    check(&ws, &base);
    let changed = fixture.file("src/pkg/bridge.py");
    let added = fixture.file("src/pkg/added.py");
    changed
        .write("from .hub import value\n__all__ = ['value']\nfrom .cycle_a import value as cycle\n")
        .unwrap();
    added.write("from .bridge import value\n").unwrap();
    ws = ws.update(&std::collections::BTreeSet::from([
        changed.clone(),
        added.clone(),
    ]));
    let mut with_added = base.to_vec();
    with_added.push("src/pkg/added.py");
    check(&ws, &with_added);
    std::fs::remove_file(added.abs_path()).unwrap();
    ws = ws.update(&std::collections::BTreeSet::from([added]));
    check(&ws, &base);
}

#[test]
fn cancelled_prefetch_crossing_chunks_does_not_publish_reverse_memo() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_python::source_support::PythonImportRoots;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/hub.py", "def value(): return 1\n")
        .file("pkg/client.py", "from .hub import value\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let names: Vec<_> = (0..129).map(|i| format!("missing.module{i}")).collect();
    let token = brokk_bifrost_core::CancellationToken::cancel_after_checks_for_test(4);
    let prefetched = analyzer.inner.prefetch_path_symbols(&names, &[], &token);
    assert!(token.cancel_after_checks_tripped_for_test());
    let roots = BuildImportRoots::new();
    let resolver = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: Some(&prefetched),
    };
    assert!(
        resolver.prefetched_path_module_fqn(&names[0]).is_some(),
        "first chunk completed"
    );
    assert!(
        resolver.prefetched_path_module_fqn(&names[128]).is_none(),
        "second chunk was stopped"
    );
    {
        let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        let _ = analyzer.referencing_files_of(&fixture.file("pkg/hub.py"));
    }
    let references = analyzer.referencing_files_of(&fixture.file("pkg/hub.py"));
    assert!(
        references.contains(&fixture.file("pkg/client.py")),
        "cancelled build must not publish a partial memo"
    );
}

#[test]
fn old_prefetch_falls_back_after_selection_changes() {
    use brokk_bifrost_python::source_support::{
        PythonImportRoots, resolve_module_code_unit_with_roots,
    };
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("pkg/__init__.py", "")
        .file("pkg/dep.py", "VALUE = 1\n")
        .file("pkg/client.py", "import pkg.dep\n")
        .build();
    let ws = workspace(&fixture);
    let old = python(&ws);
    let client = fixture.file("pkg/client.py");
    let raw = old.inner.prefetch_path_symbols(
        &["pkg.dep".into()],
        std::slice::from_ref(&client),
        &brokk_bifrost_core::CancellationToken::new(),
    );
    let added = fixture.file("pkg/other.py");
    added.write("VALUE = 2\n").unwrap();
    let updated = ws.update(&std::collections::BTreeSet::from([added]));
    let current = python(&updated);
    let roots = BuildImportRoots::new();
    let batch = OperationRoots {
        analyzer: current,
        roots: &roots,
        prefetched: Some(&raw),
    };
    assert!(batch.prefetched_batch_path_module_fqn("pkg.dep").is_none());
    let actual = resolve_module_code_unit_with_roots(current, Some(&client), "pkg.dep", &batch);
    let fresh_ws = workspace(&fixture);
    let fresh = python(&fresh_ws);
    let expected = resolve_module_code_unit_with_roots(
        fresh,
        Some(&client),
        "pkg.dep",
        &brokk_bifrost_python::source_support::UncachedImportRoots,
    );
    assert!(actual.is_some());
    assert_eq!(actual, expected);
}

#[test]
fn question_collection_stops_inside_a_file() {
    use std::cell::Cell;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "pkg/client.py",
            "from ..deep import item\nimport alpha\nimport beta\n",
        )
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let file = fixture.file("pkg/client.py");
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let imports = analyzer.import_info_of(scope.token(), &file);
    let calls = Cell::new(0usize);
    let keep_going = || {
        calls.set(calls.get() + 1);
        calls.get() < 2
    };
    let (names, _) = brokk_bifrost_python::imports::prefetch_module_questions(
        &file,
        &imports,
        1024,
        &keep_going,
    );
    assert!(names.is_empty());
    assert_eq!(calls.get(), 2);
    let (names, full) =
        brokk_bifrost_python::imports::prefetch_module_questions(&file, &imports, 1, &|| true);
    assert!(names.is_empty());
    assert!(full);
}

#[test]
fn stale_prefetch_does_not_fill_file_memos() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/dep.py", "def value(): return 1\n")
        .file("pkg/client.py", "from pkg.dep import value\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let client = fixture.file("pkg/client.py");
    let store = Arc::clone(&analyzer.inner.store_context.store);
    REVERSE_BEFORE_PUBLICATION.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            store
                .ensure_language_epoch_values(&[(
                    "python".into(),
                    "foreign-generation-test".into(),
                )])
                .unwrap();
        }))
    });
    let (_, receipt) =
        QueryReadReceipt::capture_deferred(analyzer, || analyzer.build_reverse_import_index());
    assert!(
        !receipt.incomplete_reasons().is_empty(),
        "generation advance must prevent publication"
    );
    assert!(!analyzer.memos().imported_code_units.contains_live(&client));
    let (_, point_receipt) =
        QueryReadReceipt::capture_deferred(analyzer, || analyzer.imported_code_units_of(&client));
    assert!(
        !point_receipt.incomplete_reasons().is_empty(),
        "point lookup must enforce its generation fence"
    );
    let project = fixture.project_dyn();
    let context = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
        project.as_ref(),
        Arc::clone(&analyzer.inner.store_context.store),
        false,
    );
    let fresh_ws = WorkspaceAnalyzer::build_with_store_context_for_test(
        project,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        context,
    )
    .unwrap();
    let fresh = python(&fresh_ws);
    let units = fresh.imported_code_units_of(&client);
    assert!(
        units
            .iter()
            .any(|unit| unit.source() == &fixture.file("pkg/dep.py"))
    );
}

#[test]
fn warm_file_memos_skip_reverse_prefetch_readers() {
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/dep.py", "def value(): return 1\n")
        .file("pkg/client.py", "from pkg.dep import value\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let files = analyzer.inner.all_files();
    for file in &files {
        let _ = analyzer.imported_code_units_of(file);
    }
    assert!(
        files
            .iter()
            .all(|file| analyzer.memos().imported_code_units.contains_live(file))
    );
    let first = analyzer.build_reverse_import_index();
    analyzer
        .memos()
        .reverse_import_index
        .retire_with(|(cell, _)| cell.invalidate_all());
    REVERSE_PREFETCH_READS.with(|counts| counts.set((0, 0)));
    let second = analyzer.build_reverse_import_index();
    assert_eq!(*first, *second);
    assert!(
        second
            .get(&fixture.file("pkg/dep.py"))
            .is_some_and(|files| files.contains(&fixture.file("pkg/client.py")))
    );
    REVERSE_PREFETCH_READS.with(|counts| assert_eq!(counts.get(), (0, 0)));
}

#[test]
fn reverse_prefetch_anchors_only_relative_importers() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/dep.py", "VALUE = 1\n")
        .file("pkg/relative.py", "from .dep import VALUE\n")
        .file("pkg/absolute.py", "from pkg.dep import VALUE\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let reverse = analyzer.compute_reverse_import_index(false);
    assert!(
        reverse
            .get(&fixture.file("pkg/dep.py"))
            .is_some_and(|files| files.contains(&fixture.file("pkg/relative.py"))
                && files.contains(&fixture.file("pkg/absolute.py")))
    );
    REVERSE_PREFETCH_IMPORTERS
        .with(|files| assert_eq!(*files.borrow(), vec![fixture.file("pkg/relative.py")]));
}

#[test]
fn reverse_prefetch_caps_relative_importers_and_falls_back() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pkg/__init__.py", "")
        .file("pkg/dep.py", "VALUE = 1\n")
        .file("pkg/r1.py", "from .dep import VALUE\n")
        .file("pkg/r2.py", "from .dep import VALUE\n")
        .file("pkg/r3.py", "from .dep import VALUE\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    // Room for exactly one importer path; the rest must use point reads.
    REVERSE_IMPORTER_BYTES_CAP
        .with(|cap| cap.set(Some(std::mem::size_of::<ProjectFile>() + "pkg/r1.py".len())));
    let reverse = analyzer.compute_reverse_import_index(false);
    REVERSE_IMPORTER_BYTES_CAP.with(|cap| cap.set(None));
    let importers = REVERSE_PREFETCH_IMPORTERS.with(|files| files.borrow().clone());
    assert_eq!(importers.len(), 1, "{importers:?}");
    let referrers = reverse
        .get(&fixture.file("pkg/dep.py"))
        .cloned()
        .unwrap_or_default();
    for name in ["pkg/r1.py", "pkg/r2.py", "pkg/r3.py"] {
        assert!(
            referrers.contains(&fixture.file(name)),
            "{name} missing: {referrers:?}"
        );
    }
}

#[test]
fn retained_import_prefetch_shares_state_and_honors_cancellation() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::UnretainedImportInfos;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("client.py", "import original\n")
        .file("clean.py", "import clean\n")
        .build();
    let mut ws = workspace(&fixture);
    let file = fixture.file("client.py");
    file.write("import updated\n").unwrap();
    ws = ws.update(&std::collections::BTreeSet::from([file.clone()]));
    let analyzer = python(&ws);
    let state = analyzer.inner.fetch_file_state(&file).unwrap();
    assert!(!state.imports.is_empty());
    let token = brokk_bifrost_core::CancellationToken::new();
    let result = analyzer
        .inner
        .bulk_import_infos_unretained(std::slice::from_ref(&file), &token);
    let UnretainedImportInfos::Retained(shared) = result.get(&file).unwrap() else {
        panic!("expected retained state");
    };
    assert!(std::sync::Arc::ptr_eq(&state, shared));
    token.cancel();
    assert!(
        analyzer
            .inner
            .bulk_import_infos_unretained(&[file, fixture.file("clean.py")], &token)
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20757: Python module lookup can miss a certified directory-link alias without a path refusal"
)]
fn certified_directory_link_module_lookup_is_an_index_miss() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
    use brokk_bifrost_python::source_support::resolve_module_code_unit;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("real_pkg/helper.py", "def f(): pass\n")
        .file(
            "caller.py",
            "from link_pkg import helper\nimport link_pkg.helper\n",
        )
        .file("other.py", "def other(): pass\n")
        .build();
    std::os::unix::fs::symlink("real_pkg", fixture.root().join("link_pkg")).unwrap();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let listing = workspace
        .analyzer()
        .project()
        .all_files_with_omissions()
        .unwrap();
    let row = listing
        .omissions()
        .iter()
        .find(|o| o.path == std::path::Path::new("link_pkg"))
        .unwrap();
    assert_eq!(row.reason, WorkspaceFileOmissionReason::SymlinkToDirectory);
    assert!(row.directory_entries.is_some(), "{row:?}");
    let analyzer = python(&workspace);
    let (answer, reads) = capture_query_reads(analyzer, || {
        resolve_module_code_unit(
            analyzer,
            Some(&fixture.file("caller.py")),
            "link_pkg.helper",
        )
    });
    assert!(answer.is_none(), "{answer:?}");
    assert!(
        !format!("{:?}", reads.keys()).contains("link_pkg/helper.py"),
        "{:?}",
        reads.keys()
    );
    let gaps = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(
        workspace.analyzer(),
    );
    let gap = gaps
        .iter()
        .find(|g| g.path == "link_pkg/helper.py")
        .unwrap();
    assert!(gap.language_wide() && gap.is_unattributable(), "{gap:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: sibling Python roots reuse shared ancestor observations and replay their receipts"
)]
fn shared_ancestor_observations_are_cached_and_replayed() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_core::analyzer::project::{Project, ProjectFileSnapshot};
    use brokk_bifrost_core::analyzer::project_reads::{
        ProjectReadSlot, ReadCapability, WorkspacePathKind,
    };
    use brokk_bifrost_python::declarations::PythonImportRootInputs;
    use brokk_bifrost_python::source_support::PythonImportRoots;
    struct CountingProject<'a> {
        inner: &'a dyn Project,
        project_reads: ProjectReadSlot,
        manifest_reads: std::sync::atomic::AtomicUsize,
        marker_probes: std::sync::atomic::AtomicUsize,
    }
    impl Project for CountingProject<'_> {
        fn root(&self) -> &std::path::Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn install_read_recorder(&self, capability: ReadCapability) -> bool {
            self.inner.install_read_recorder(capability.clone());
            self.project_reads.install(capability);
            true
        }
        fn lookup_literal(
            &self,
            path: &std::path::Path,
        ) -> (Option<ProjectFile>, WorkspacePathKind) {
            if path == std::path::Path::new("pkg/__init__.py") {
                self.marker_probes.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.lookup_literal(path)
        }
        fn read_file_snapshot(&self, file: &ProjectFile) -> std::io::Result<ProjectFileSnapshot> {
            if file.rel_path() == std::path::Path::new("pyproject.toml") {
                self.manifest_reads.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.read_file_snapshot(file)
        }
    }
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("pyproject.toml", "[project]\nname='root'\n")
        .file("pkg/__init__.py", "")
        .file("pkg/a/one.py", "VALUE = 1\n")
        .file("pkg/b/two.py", "VALUE = 2\n")
        .build();
    let ws = workspace(&fixture);
    let analyzer = python(&ws);
    let counting = CountingProject {
        inner: analyzer.project(),
        project_reads: ProjectReadSlot::default(),
        manifest_reads: Default::default(),
        marker_probes: Default::default(),
    };
    let roots = BuildImportRoots::new();
    let inputs = RootInputs {
        analyzer,
        project: &counting,
        roots: &roots,
    };
    let manifest = std::path::Path::new("pyproject.toml");
    let marker = std::path::Path::new("pkg/__init__.py");
    let (_, first) = capture_query_reads(analyzer, || {
        assert!(matches!(
            inputs.configuration_source_status(manifest).unwrap(),
            brokk_bifrost_python::declarations::PythonImportRootConfigSource::Present(_)
        ));
        assert_eq!(
            inputs.marker_presence(marker),
            brokk_bifrost_python::declarations::PythonMarkerPresence::Present
        );
    });
    let (_, second) = capture_query_reads(analyzer, || {
        assert!(matches!(
            inputs.configuration_source_status(manifest).unwrap(),
            brokk_bifrost_python::declarations::PythonImportRootConfigSource::Present(_)
        ));
        assert_eq!(
            inputs.marker_presence(marker),
            brokk_bifrost_python::declarations::PythonMarkerPresence::Present
        );
    });
    assert_eq!(first.keys(), second.keys());
    let operation = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: None,
    };
    for path in ["pkg/a/one.py", "pkg/b/two.py"] {
        assert!(matches!(
            operation.selection(&counting, &fixture.file(path)),
            brokk_bifrost_python::declarations::PythonImportRootOutcome::Selected(_)
        ));
    }
    assert_eq!(counting.manifest_reads.load(Ordering::Relaxed), 1);
    assert_eq!(counting.marker_probes.load(Ordering::Relaxed), 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: a hidden Python mount competes with indexed sibling import names"
)]
fn unknown_mount_competes_with_indexed_module_and_import_bindings() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, DefinitionLookupStatus, resolve_definition_batch_with_source,
    };
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_python::imports::{
        resolve_import_bindings_with_roots, resolve_imports_batched,
    };
    use brokk_bifrost_python::source_support::{
        resolve_module_code_unit, resolve_module_code_unit_with_roots,
    };

    let source = concat!(
        "import pkg.target\nfrom pkg.target import Widget\n",
        "import pkg\nfrom pkg import target\nWidget()\n",
    );
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "a/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere=['src']\n",
        )
        .file("a/src/pkg/__init__.py", "")
        .file("a/src/pkg/target.py", "class Widget: pass\n")
        .file("b/pyproject.toml", "[broken")
        .file("b/src/pkg/__init__.py", "")
        .file("b/src/pkg/target.py", "class Widget: pass\n")
        .file("client.py", source)
        .file("a/src/client.py", source)
        .file("b/src/client.py", source)
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = python(&workspace);
    let cancellation = brokk_bifrost_core::CancellationToken::new();
    let questions = vec!["pkg".to_owned(), "pkg.target".to_owned()];
    let prefetched = analyzer
        .inner
        .prefetch_path_symbols(&questions, &[], &cancellation);
    let roots = BuildImportRoots::new();
    let operation = OperationRoots {
        analyzer,
        roots: &roots,
        prefetched: Some(&prefetched),
    };
    for (name, selected) in [
        ("client.py", false),
        ("b/src/client.py", false),
        ("a/src/client.py", true),
    ] {
        let importer = fixture.file(name);
        for module in ["pkg", "pkg.target"] {
            let answer = resolve_module_code_unit(analyzer, Some(&importer), module);
            if selected {
                assert!(
                    answer
                        .as_ref()
                        .is_some_and(|unit| { unit.source().rel_path().starts_with("a/src") }),
                    "{name} {module}: {answer:?}"
                );
            } else {
                assert!(answer.is_none(), "{name} {module}: {answer:?}");
            }
        }
        for module in ["pkg", "pkg.target"] {
            let answer =
                resolve_module_code_unit_with_roots(analyzer, Some(&importer), module, &operation);
            assert_eq!(answer.is_some(), selected, "prefetched {name} {module}");
        }
        let scope = AnalyzerQueryScope::new(analyzer);
        let prefetched_bindings =
            resolve_import_bindings_with_roots(analyzer, scope.token(), &importer, &operation);
        assert_eq!(
            !prefetched_bindings.is_empty(),
            selected,
            "prefetched {name}"
        );
        let imports = analyzer.import_info_of(scope.token(), &importer);
        assert_eq!(imports.len(), 4);
        for answer in resolve_imports_batched(analyzer, &importer, &imports) {
            if selected {
                assert!(!answer.is_empty(), "{name}");
                assert!(
                    answer
                        .iter()
                        .all(|(_, unit)| unit.source().rel_path().starts_with("a/src"))
                );
            } else {
                assert!(answer.is_empty(), "{name}: {answer:?}");
            }
        }
        let start = source.rfind("Widget").unwrap();
        let request = DefinitionLookupRequest {
            file: importer.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + "Widget".len()),
        };
        let outcome = resolve_definition_batch_with_source(
            workspace.analyzer(),
            vec![request],
            importer,
            std::sync::Arc::from(source),
        )
        .remove(0);
        if selected {
            assert!(
                outcome
                    .definitions
                    .iter()
                    .any(|unit| { unit.source().rel_path().starts_with("a/src") }),
                "{name}: {outcome:?}"
            );
        } else if name == "client.py" {
            assert_eq!(
                outcome.status,
                DefinitionLookupStatus::Incomplete,
                "{name}: {outcome:?}"
            );
            assert!(
                outcome
                    .diagnostics
                    .iter()
                    .any(|d| d.kind == "python_provider_open"),
                "{name}: {outcome:?}"
            );
        } else {
            assert!(outcome.definitions.is_empty(), "{name}: {outcome:?}");
            assert!(
                outcome.diagnostics.iter().any(|d| {
                    d.kind == "query_obligation"
                        && d.message
                            .starts_with(&format!("python_unknown_placement:{name}:"))
                }),
                "{name}: {outcome:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: withheld reexports and imports shadow prior bindings in source order"
)]
fn withheld_imports_shadow_earlier_exports_and_bindings() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_python::imports::resolve_exported_fqn;
    use brokk_bifrost_python::source_support::import_binder_from_imports;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("bad/pyproject.toml", "[broken")
        .file("bad/src/uncertain.py", "class Target: pass\n")
        .file("bad/src/pkg/Target.py", "class Inner: pass\n")
        .file("pkg/__init__.py", "")
        .file("known.py", "class Target: pass\n")
        .file("third.py", "class Target: pass\n")
        .file("healthy_star.py", "class Target: pass\n")
        .file(
            "facade_parent.py",
            "class Target: pass\nfrom uncertain import Target\n",
        )
        .file(
            "facade_child.py",
            "class Target: pass\nfrom pkg import Target\n",
        )
        .file(
            "facade_star.py",
            "from healthy_star import *\nfrom uncertain import Target\n",
        )
        .file(
            "parent.py",
            "from known import Target\nfrom uncertain import Target\n",
        )
        .file(
            "child.py",
            "from known import Target\nfrom pkg import Target\n",
        )
        .file(
            "star.py",
            "from known import Target\nfrom uncertain import *\n",
        )
        .file(
            "later.py",
            concat!(
                "from known import Target\nfrom uncertain import Target\n",
                "from third import Target\n"
            ),
        )
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = python(&workspace);
    let scope = AnalyzerQueryScope::new(analyzer);
    assert!(!resolve_exported_fqn(analyzer, None, "known.Target").is_empty());
    for module in ["facade_parent", "facade_child", "facade_star"] {
        let answer = resolve_exported_fqn(analyzer, None, &format!("{module}.Target"));
        assert!(answer.is_empty(), "{module}: {answer:?}");
    }
    for path in ["parent.py", "child.py", "star.py", "later.py"] {
        let file = fixture.file(path);
        let imports = analyzer.import_info_of(scope.token(), &file);
        assert!(imports.len() >= 2, "{path}");
        let binder = import_binder_from_imports(analyzer, &file, &imports);
        if path == "later.py" {
            assert_eq!(
                binder.bindings.get("Target").unwrap().module_specifier,
                "third"
            );
        } else if path == "star.py" {
            let binding = binder.bindings.get("Target").unwrap();
            assert_eq!(binding.module_specifier, "uncertain");
            assert_eq!(
                binding.kind,
                brokk_bifrost_core::analyzer::usages::model::ImportKind::Named
            );
            assert_eq!(binding.imported_name.as_deref(), Some("Target"));
        } else {
            let binding = binder.bindings.get("Target").unwrap();
            assert_eq!(
                binding.module_specifier,
                if path == "parent.py" {
                    "uncertain"
                } else {
                    "pkg.Target"
                }
            );
            assert_eq!(
                binding.kind,
                if path == "parent.py" {
                    brokk_bifrost_core::analyzer::usages::model::ImportKind::Named
                } else {
                    brokk_bifrost_core::analyzer::usages::model::ImportKind::Namespace
                }
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: withheld imports retain submodule identity and remove shadowed bindings"
)]
fn withheld_imports_remove_resolved_bindings_and_hide_child_class() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_core::analyzer::usages::model::ImportKind;
    use brokk_bifrost_python::imports::{module_replacement_of, resolve_import_bindings};
    use brokk_bifrost_python::source_support::import_binder_from_imports;

    let child_source = concat!(
        "import sys\nfrom pkg import child as alias\nx = alias()\n",
        "sys.modules[__name__] = alias\n",
    );
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("bad/pyproject.toml", "[broken")
        .file("bad/src/uncertain.py", "class Target: pass\n")
        .file("bad/src/pkg/Target.py", "class Inner: pass\n")
        .file("bad/src/pkg/child.py", "class Inner: pass\n")
        .file("bad/src/pkg/missing_child.py", "class Inner: pass\n")
        .file(
            "bad/src/relative.py",
            "from known import Target\nfrom .local import Target\n",
        )
        .file(
            "pkg/__init__.py",
            "class child: pass\nfrom uncertain import sub\n",
        )
        .file("pkg/sub.py", "class Inner: pass\n")
        .file("child_facade.py", "from pkg import child\n")
        .file("missing_facade.py", "from pkg import missing_child\n")
        .file("sub_facade.py", "from pkg import sub\n")
        .file("impl.py", "class X: pass\n")
        .file(
            "star_good.py",
            "class X: pass\nfrom impl import X\nfrom uncertain import *\n",
        )
        .file(
            "star_bad.py",
            "class X: pass\nfrom uncertain import X\nfrom uncertain import *\n",
        )
        .file(
            "missing_user.py",
            "from pkg import missing_child as alias\n",
        )
        .file(
            "sub_user.py",
            "import sys\nfrom pkg import sub as alias\nsys.modules[__name__] = alias\n",
        )
        .file("selfpkg/__init__.py", "from . import backend\n")
        .file("selfpkg/backend.py", "class backend: pass\n")
        .file("star_pkg/__init__.py", "from exported import *\n")
        .file("star_pkg/sub.py", "class Other: pass\n")
        .file("exported.py", "class sub: pass\n")
        .file("star_facade.py", "from star_pkg import sub\n")
        .file("known.py", "class Target: pass\n")
        .file("third.py", "class Target: pass\n")
        .file(
            "facade.py",
            "class Target: pass\nfrom uncertain import Target\n",
        )
        .file(
            "parent.py",
            "from known import Target\nfrom uncertain import Target\n",
        )
        .file(
            "child.py",
            "from known import Target\nfrom pkg import Target\n",
        )
        .file(
            "facade_user.py",
            "from known import Target\nfrom facade import Target\n",
        )
        .file(
            "wild.py",
            "from known import Target\nfrom uncertain import *\n",
        )
        .file(
            "namespace.py",
            "import known as Target\nimport uncertain as Target\n",
        )
        .file(
            "later.py",
            concat!(
                "from known import Target\nfrom uncertain import Target\n",
                "from third import Target\n"
            ),
        )
        .file("use_child.py", child_source)
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = python(&workspace);
    let scope = AnalyzerQueryScope::new(analyzer);
    for path in [
        "parent.py",
        "child.py",
        "bad/src/relative.py",
        "facade_user.py",
        "wild.py",
        "namespace.py",
    ] {
        let bindings = resolve_import_bindings(analyzer, scope.token(), &fixture.file(path));
        assert!(!bindings.contains_key("Target"), "{path}: {bindings:?}");
    }
    let bindings = resolve_import_bindings(analyzer, scope.token(), &fixture.file("later.py"));
    assert_eq!(bindings.get("Target").unwrap().fq_name(), "third.Target");

    let file = fixture.file("use_child.py");
    let imports = analyzer.import_info_of(scope.token(), &file);
    let binder = import_binder_from_imports(analyzer, &file, &imports);
    let binding = binder.bindings.get("alias").unwrap();
    assert_eq!(binding.kind, ImportKind::Named);
    assert_eq!(binding.module_specifier, "pkg");
    assert_eq!(binding.imported_name.as_deref(), Some("child"));
    let resolved = resolve_import_bindings(analyzer, scope.token(), &file);
    assert_eq!(resolved.get("alias").unwrap().fq_name(), "pkg.child");
    assert!(module_replacement_of(analyzer, &file, child_source, &imports).is_none());
    let start = child_source.find("alias()").unwrap();
    let outcome = resolve_definition_batch_with_source(
        workspace.analyzer(),
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + "alias".len()),
        }],
        file,
        std::sync::Arc::from(child_source),
    )
    .remove(0);
    assert!(
        outcome
            .definitions
            .iter()
            .any(|unit| unit.fq_name() == "pkg.child"),
        "{outcome:?}"
    );
    use brokk_bifrost_python::imports::{resolve_exported_fqn, resolve_fqn_candidates};
    assert!(
        resolve_exported_fqn(analyzer, None, "child_facade.child")
            .iter()
            .any(|unit| unit.fq_name() == "pkg.child")
    );
    for (path, module, kind) in [
        (
            "missing_user.py",
            "pkg.missing_child",
            ImportKind::Namespace,
        ),
        ("sub_user.py", "pkg", ImportKind::Named),
    ] {
        let file = fixture.file(path);
        let imports = analyzer.import_info_of(scope.token(), &file);
        let binder = import_binder_from_imports(analyzer, &file, &imports);
        let binding = binder.bindings.get("alias").unwrap();
        assert_eq!(binding.module_specifier, module);
        assert_eq!(binding.kind, kind);
        assert!(!resolve_import_bindings(analyzer, scope.token(), &file).contains_key("alias"));
        let source = if path == "sub_user.py" {
            "import sys\nfrom pkg import sub as alias\nsys.modules[__name__] = alias\n"
        } else {
            "from pkg import missing_child as alias\n"
        };
        assert!(module_replacement_of(analyzer, &file, source, &imports).is_none());
    }
    for fqn in ["missing_facade.missing_child", "sub_facade.sub"] {
        assert!(
            resolve_exported_fqn(analyzer, None, fqn).is_empty(),
            "{fqn}"
        );
    }
    let backend = resolve_exported_fqn(analyzer, None, "selfpkg.backend");
    assert_eq!(backend.len(), 1, "{backend:?}");
    assert!(backend[0].is_module(), "{backend:?}");
    assert_eq!(backend[0].fq_name(), "selfpkg.backend");
    let star = resolve_exported_fqn(analyzer, None, "star_facade.sub");
    assert_eq!(star.len(), 1, "{star:?}");
    assert_eq!(star[0].fq_name(), "exported.sub");
    for (path, expected) in [("star_good.py", Some("impl.X")), ("star_bad.py", None)] {
        let file = fixture.file(path);
        let imports = analyzer.import_info_of(scope.token(), &file);
        let binder = import_binder_from_imports(analyzer, &file, &imports);
        let binding = binder.bindings.get("X").unwrap();
        assert_eq!(binding.kind, ImportKind::Named);
        assert_eq!(binding.module_specifier, "uncertain");
        assert_eq!(binding.imported_name.as_deref(), Some("X"));
        let fqn = format!("{}.X", path.trim_end_matches(".py"));
        let found = resolve_fqn_candidates(analyzer, None, &fqn, |_| panic!("unexpected fallback"));
        assert_eq!(
            found.first().map(|unit| unit.fq_name()),
            expected.map(str::to_owned)
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: an unknown source-root initializer competes with a selected root initializer"
)]
fn unknown_root_initializer_is_a_module_contender() {
    use brokk_bifrost_python::source_support::resolve_module_code_unit;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("__init__.py", "")
        .file("src/pyproject.toml", "[broken")
        .file("src/__init__.py", "")
        .file("src/client.py", "")
        .file("client.py", "")
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = python(&workspace);
    assert!(resolve_module_code_unit(analyzer, None, "__init__").is_none());
    assert!(
        resolve_module_code_unit(analyzer, Some(&fixture.file("src/client.py")), "__init__")
            .is_none()
    );
    let root = resolve_module_code_unit(analyzer, Some(&fixture.file("client.py")), "__init__");
    assert_eq!(
        root.unwrap().source().rel_path(),
        std::path::Path::new("__init__.py")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: unknown package prefixes and relative imports cannot resurrect stale bindings"
)]
fn unknown_prefix_relative_facade_and_private_wildcard_fail_closed() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
    use brokk_bifrost_python::imports::{
        module_replacement_of, resolve_exported_fqn, resolve_imports_batched,
    };
    use brokk_bifrost_python::source_support::{
        import_binder_from_imports, resolve_module_code_unit,
    };
    let wildcard = concat!(
        "import sys\nimport known as _secret\nfrom uncertain import *\n",
        "sys.modules[__name__] = _secret\n",
    );
    let clean = "import sys\nimport known as _secret\nsys.modules[__name__] = _secret\n";
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file(
            "a/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere=['src']\n",
        )
        .file("a/src/pkg/__init__.py", "")
        .file("a/src/pkg/sub/__init__.py", "")
        .file("a/src/pkg/sub/leaf.py", "class X: pass\n")
        .file("pkg/__init__.py", "")
        .file("b/src/pkg/sub/leaf.py", "class X: pass\n")
        .file("b/pyproject.toml", "[broken")
        .file("b/src/pkg/__init__.py", "")
        .file("b/src/pkg/sub/__init__.py", "")
        .file("b/src/uncertain.py", "class X: pass\n")
        .file("b/src/facade.py", "class A: pass\nfrom .local import A\n")
        .file(
            "b/src/client.py",
            "from known import A\nfrom .local import A\n",
        )
        .file("known.py", "class A: pass\n")
        .file("facade.py", "class X: pass\nfrom uncertain import X\n")
        .file("user.py", "from facade import X\n")
        .file(
            "root.py",
            "import pkg.sub.leaf\nfrom pkg.sub import leaf\nfrom pkg.sub.leaf import X\n",
        )
        .file("a/src/client.py", "")
        .file("wild.py", wildcard)
        .file("clean.py", clean)
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = python(&workspace);
    let scope = AnalyzerQueryScope::new(analyzer);
    let (relative_batch, reads) =
        brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
            brokk_bifrost_python::source_support::resolve_module_code_units_batch_with_roots(
                analyzer,
                None,
                &[".local".to_owned()],
                &brokk_bifrost_python::source_support::UncachedImportRoots,
            )
        });
    assert_eq!(relative_batch, vec![None]);
    assert!(reads.keys().is_empty(), "{reads:?}");
    let root = fixture.file("root.py");
    assert!(resolve_module_code_unit(analyzer, Some(&root), "pkg.sub.leaf").is_none());
    let known = resolve_module_code_unit(
        analyzer,
        Some(&fixture.file("a/src/client.py")),
        "pkg.sub.leaf",
    );
    assert!(known.is_some_and(|u| u.source().rel_path().starts_with("a/src")));
    let imports = analyzer.import_info_of(scope.token(), &root);
    assert_eq!(imports.len(), 3);
    assert!(
        resolve_imports_batched(analyzer, &root, &imports)
            .iter()
            .all(Vec::is_empty)
    );
    let facade = fixture.file("b/src/facade.py");
    let index = brokk_bifrost_python::source_support::compute_export_index_of(
        analyzer,
        scope.token(),
        &facade,
    );
    assert!(matches!(
        index.exports_by_name.get("A"),
        Some(brokk_bifrost_core::analyzer::usages::model::ExportEntry::ReexportedNamed {
            module_specifier, imported_name,
        }) if module_specifier == ".local" && imported_name == "A"
    ));
    let relative = fixture.file("b/src/client.py");
    let imports = analyzer.import_info_of(scope.token(), &relative);
    let binder = import_binder_from_imports(analyzer, &relative, &imports);
    assert_eq!(binder.bindings.get("A").unwrap().module_specifier, ".local");
    assert!(resolve_exported_fqn(analyzer, None, "facade.X").is_empty());
    let user = fixture.file("user.py");
    let imports = analyzer.import_info_of(scope.token(), &user);
    assert!(
        resolve_imports_batched(analyzer, &user, &imports)
            .iter()
            .all(Vec::is_empty)
    );
    for (path, source, expected) in [("wild.py", wildcard, false), ("clean.py", clean, true)] {
        let file = fixture.file(path);
        let imports = analyzer.import_info_of(scope.token(), &file);
        let binder = import_binder_from_imports(analyzer, &file, &imports);
        let binding = binder.bindings.get("_secret").unwrap();
        if !expected {
            assert_eq!(binding.module_specifier, "uncertain");
            assert_eq!(binding.imported_name.as_deref(), Some("_secret"));
        }
        assert_eq!(
            module_replacement_of(analyzer, &file, source, &imports).is_some(),
            expected,
            "{path}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: converging re-exports skipped already-visited explicit exports and fell back to \
     submodule"
)]
fn converging_reexports_preserve_explicit_class_over_submodule() {
    use brokk_bifrost_python::imports::resolve_exported_fqn;

    fn assert_only_class(fixture: &crate::inline_project::BuiltInlineTestProject, module: &str) {
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        );
        let analyzer = python(&workspace);
        let found = resolve_exported_fqn(analyzer, None, &format!("{module}.Child"));
        assert_eq!(found.len(), 1, "{module}: {found:?}");
        assert_eq!(found[0].fq_name(), "pkg.Child", "{module}: {found:?}");
        assert!(!found[0].is_module(), "{module}: {found:?}");
        assert_eq!(
            found[0].source().rel_path(),
            std::path::Path::new("pkg/__init__.py"),
            "{module}: {found:?}"
        );
    }

    let direct = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("facade.py", "from a import *\nfrom b import *\n")
        .file("a.py", "from pkg import Child\n")
        .file("b.py", "from pkg import Child\n")
        .file("pkg/__init__.py", "class Child: pass\n")
        .file("pkg/Child.py", "class SubmoduleChild: pass\n")
        .file("two_hop.py", "from two_a import *\nfrom two_b import *\n")
        .file("two_a.py", "from mid import Child\n")
        .file("two_b.py", "from mid import Child\n")
        .file("mid/__init__.py", "from pkg import Child\n")
        .file("mid/Child.py", "class MidSubmoduleChild: pass\n")
        .build();
    assert_only_class(&direct, "facade");
    assert_only_class(&direct, "two_hop");

    let contender = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("facade.py", "from a import *\nfrom b import *\n")
        .file("a.py", "from pkg import Child\n")
        .file("b.py", "from pkg import Child\n")
        .file("pkg/__init__.py", "class Child: pass\n")
        .file("pkg/Child.py", "class SubmoduleChild: pass\n")
        .file("other/pyproject.toml", "[broken")
        .file("other/pkg/Child.py", "class OtherSubmoduleChild: pass\n")
        .build();
    assert_only_class(&contender, "facade");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: omitted unknown-root Python modules left file-graph, importer-search, RQL, \
     and derived topology lookups reporting complete/empty instead of unavailable"
)]
fn withheld_python_roots_report_file_graph_gaps_and_preserve_controls() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;
    use brokk_bifrost_analysis::analyzer::usages::candidates as import_candidates;
    use brokk_bifrost_analysis::analyzer::usages::file_usage_graph::{
        WorkspaceFileUsageGraphBuildOutcome, build_workspace_file_usage_graph_with_cancellation,
    };
    use brokk_bifrost_core::analyzer::capabilities::{
        ImportAnalysisProvider, ImportEdgeFactsVisit, ImportFileCompleteness,
        WorkspaceImportGapCause,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("broken/pyproject.toml", "[broken")
        .file("broken/uncertain/__init__.py", "class Secret: pass\n")
        .file("broken/uncertain/local.py", "from . import helper\n")
        .file("broken/uncertain/helper.py", "VALUE = 1\n")
        .file("broken/explicit_pkg/Child.py", "class Other: pass\n")
        .file("explicit_pkg/__init__.py", "class Child: pass\n")
        .file("explicit_user.py", "from explicit_pkg import Child\n")
        .file("importer.py", "from uncertain import Secret\n")
        .file("healthy_target.py", "class Public: pass\n")
        .file("healthy_importer.py", "from healthy_target import Public\n")
        .file("unrelated.py", "x = 1\n")
        .file(
            "root_a/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("root_a/src/shared_mod.py", "A = 1\n")
        .file("root_a/src/local_user.py", "import shared_mod\n")
        .file(
            "root_b/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = [\"src\"]\n",
        )
        .file("root_b/src/shared_mod.py", "B = 2\n")
        .file("ambiguous_user.py", "import shared_mod\n")
        .build();
    let workspace = fixture
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = python(&workspace);
    let importer = fixture.file("importer.py");
    let broken_rel = fixture.file("broken/uncertain/local.py");
    let explicit_init = fixture.file("explicit_pkg/__init__.py");
    let explicit_user = fixture.file("explicit_user.py");
    let healthy_importer = fixture.file("healthy_importer.py");
    let healthy_target = fixture.file("healthy_target.py");
    let unrelated = fixture.file("unrelated.py");
    let root_a_mod = fixture.file("root_a/src/shared_mod.py");
    let root_b_mod = fixture.file("root_b/src/shared_mod.py");
    let root_a_user = fixture.file("root_a/src/local_user.py");
    let ambiguous_user = fixture.file("ambiguous_user.py");
    let uncertain_init = fixture.file("broken/uncertain/__init__.py");

    let scope = AnalyzerQueryScope::new(analyzer);
    let importer_infos = analyzer.import_info_of(scope.token(), &importer);
    let broken_rel_infos = analyzer.import_info_of(scope.token(), &broken_rel);
    let explicit_infos = analyzer.import_info_of(scope.token(), &explicit_user);
    let healthy_infos = analyzer.import_info_of(scope.token(), &healthy_importer);
    let root_a_infos = analyzer.import_info_of(scope.token(), &root_a_user);
    let ambiguous_infos = analyzer.import_info_of(scope.token(), &ambiguous_user);

    // 1. Unknown-root import: workspace_imported_files_from_infos reports the typed gap,
    // and imported_files_from_infos fails closed with None + SemanticEvidenceGap.
    let answer = analyzer.workspace_imported_files_from_infos(&importer, &importer_infos);
    assert!(
        answer
            .gaps
            .iter()
            .any(|gap| gap.cause == WorkspaceImportGapCause::PythonImportRootUnavailable),
        "expected PythonImportRootUnavailable gap, got {answer:?}"
    );
    let (direct, receipt) =
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            analyzer,
            || analyzer.imported_files_from_infos(&importer, &importer_infos),
        );
    assert!(
        direct.is_none(),
        "imported_files_from_infos must fail closed (None) on withheld roots: {direct:?}"
    );
    assert!(
        receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| { matches!(reason, QueryReadIncomplete::SemanticEvidenceGap { .. }) }),
        "imported_files_from_infos must record SemanticEvidenceGap when returning None"
    );

    // 2. Relative import inside an unknown-root file also reports PythonImportRootUnavailable.
    let rel_answer = analyzer.workspace_imported_files_from_infos(&broken_rel, &broken_rel_infos);
    assert!(
        rel_answer
            .gaps
            .iter()
            .any(|gap| gap.cause == WorkspaceImportGapCause::PythonImportRootUnavailable),
        "unknown-root relative importer must report gap: {rel_answer:?}"
    );

    // 3. Controls: healthy single-root, explicit export winning over withheld
    // submodule contender, importer-scoped root_a, and ambiguous multi-root.
    let explicit_answer =
        analyzer.workspace_imported_files_from_infos(&explicit_user, &explicit_infos);
    assert!(
        explicit_answer.gaps.is_empty(),
        "explicit export must not report withheld submodule contender: {explicit_answer:?}"
    );
    assert_eq!(
        explicit_answer.files,
        std::iter::once(explicit_init.clone()).collect()
    );
    let (explicit_direct, explicit_receipt) =
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            analyzer,
            || analyzer.imported_files_from_infos(&explicit_user, &explicit_infos),
        );
    assert_eq!(
        explicit_direct,
        Some(std::iter::once(explicit_init).collect())
    );
    assert!(
        explicit_receipt.incomplete_reasons().is_empty(),
        "explicit export must not record SemanticEvidenceGap: {:?}",
        explicit_receipt.incomplete_reasons()
    );
    let healthy_answer =
        analyzer.workspace_imported_files_from_infos(&healthy_importer, &healthy_infos);
    assert!(healthy_answer.gaps.is_empty(), "{healthy_answer:?}");
    assert_eq!(
        healthy_answer.files,
        std::iter::once(healthy_target.clone()).collect()
    );
    let root_a_answer = analyzer.workspace_imported_files_from_infos(&root_a_user, &root_a_infos);
    assert!(root_a_answer.gaps.is_empty(), "{root_a_answer:?}");
    assert_eq!(
        root_a_answer.files,
        std::iter::once(root_a_mod.clone()).collect()
    );
    let ambiguous_answer =
        analyzer.workspace_imported_files_from_infos(&ambiguous_user, &ambiguous_infos);
    assert!(ambiguous_answer.gaps.is_empty(), "{ambiguous_answer:?}");
    assert_eq!(
        ambiguous_answer.files,
        [root_a_mod.clone(), root_b_mod.clone()]
            .into_iter()
            .collect(),
        "multi-root ambiguity must retain all matching files for RQL/file_graph"
    );

    // 4. Whole-workspace file usage graph reports Incomplete with PythonImportRootUnavailable.
    let cancel = CancellationToken::new();
    match build_workspace_file_usage_graph_with_cancellation(
        workspace.analyzer(),
        scope.token(),
        &std::collections::BTreeSet::from([
            brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem::Python,
        ]),
        &cancel,
    ) {
        WorkspaceFileUsageGraphBuildOutcome::Incomplete(_, counts) => {
            assert!(
                counts
                    .get(&WorkspaceImportGapCause::PythonImportRootUnavailable)
                    .copied()
                    .unwrap_or(0)
                    >= 2,
                "expected PythonImportRootUnavailable counts for importer + broken_rel: {counts:?}"
            );
        }
        _ => panic!("expected Incomplete file usage graph"),
    }

    // 5. Transitive importer discovery conservatively retains withheld importers.
    let all_files: Vec<_> = analyzer
        .project()
        .all_files()
        .unwrap()
        .into_iter()
        .collect();
    let seeds = std::iter::once(uncertain_init).collect();
    let importers = import_candidates::find_transitive_importers_with_cancellation(
        all_files,
        analyzer,
        scope.token(),
        &seeds,
        &cancel,
    );
    assert!(
        importers.contains(&importer),
        "withheld importer must be conservatively retained: {importers:?}"
    );
    assert!(
        importers.contains(&broken_rel),
        "unknown-root relative importer must be conservatively retained: {importers:?}"
    );
    assert!(
        !importers.contains(&unrelated) && !importers.contains(&healthy_importer),
        "unrelated healthy files must not be pulled in: {importers:?}"
    );

    // 6. Structural derived topology visitor marks withheld files Partial, not Complete.
    let batch = [
        healthy_importer.clone(),
        explicit_user.clone(),
        importer.clone(),
    ];
    let mut seen = Vec::new();
    let visit_outcome = analyzer.for_each_import_edge_facts_from_infos(
        &batch,
        None,
        &Default::default(),
        Some(&cancel),
        &mut |file, _, completeness| {
            seen.push((file.clone(), completeness));
            true
        },
    );
    assert_eq!(visit_outcome, ImportEdgeFactsVisit::Partial);
    assert_eq!(
        seen,
        vec![
            (healthy_importer, ImportFileCompleteness::Complete),
            (explicit_user, ImportFileCompleteness::Complete),
            (importer, ImportFileCompleteness::Partial),
        ]
    );
}
