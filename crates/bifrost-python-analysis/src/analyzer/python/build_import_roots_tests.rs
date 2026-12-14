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
    let rows =
        spellings.authority_rows_with(|file| roots.declared(analyzer, analyzer.project(), file));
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
                cached.declared(analyzer.project(), &file),
                uncached.declared(analyzer.project(), &file)
            );
            assert_eq!(
                cached.effective(analyzer.project(), &file),
                uncached.effective(analyzer.project(), &file)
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
            cached
                .declared(analyzer.project(), &fixture.file("src/pkg/a.py"))
                .as_deref(),
            Some(std::path::Path::new("src"))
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
        cached
            .declared(analyzer.project(), &fixture.file("src/pkg/a.py"))
            .as_deref(),
        Some(std::path::Path::new(""))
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
                brokk_bifrost_python::declarations::python_module_name(left.project(), &file);
            let fresh_name =
                brokk_bifrost_python::declarations::python_module_name(right.project(), &file);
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
        fn declared(
            &self,
            _: &dyn brokk_bifrost_core::analyzer::project::Project,
            _: &ProjectFile,
        ) -> Option<std::path::PathBuf> {
            panic!("workspace scan must not use uncached root probes")
        }
        fn effective(
            &self,
            _: &dyn brokk_bifrost_core::analyzer::project::Project,
            _: &ProjectFile,
        ) -> std::path::PathBuf {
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
