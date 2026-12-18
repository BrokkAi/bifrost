//! Hierarchy result and read-attribution regression tests.

use crate::analyzer::kotlin::KotlinAnalyzer;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_core::analyzer::CodeUnitIndex;
use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use std::collections::BTreeSet;

fn fixture() -> (BuiltInlineTestProject, ProjectFile, KotlinAnalyzer) {
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "lib/Library.kt",
            "package lib\n\
             \n\
             open class Base(val seed: Int)\n\
             \n\
             interface Contract\n",
        )
        .file(
            "app/Children.kt",
            "package app\n\
             \n\
             import lib.Base\n\
             import lib.Contract\n\
             \n\
             open class First : Base(1), Contract\n\
             class Second : First()\n\
             class Third : First()\n\
             class Fourth : Second()\n",
        )
        .file(
            "wild/Child.kt",
            "package wild\n\nimport lib.*\n\nclass Wildcard : Base(2)\n",
        )
        .build();
    let wild = ProjectFile::new(fixture.root(), "wild/Child.kt");
    let analyzer = KotlinAnalyzer::new(fixture.project_arc());
    brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&analyzer);
    (fixture, wild, analyzer)
}

fn base_unit(analyzer: &KotlinAnalyzer) -> CodeUnit {
    analyzer
        .all_declarations()
        .into_iter()
        .find(|unit| unit.fq_name() == "lib.Base")
        .expect("fixture declares lib.Base")
}

fn class_unit(analyzer: &KotlinAnalyzer, fq_name: &str) -> CodeUnit {
    analyzer
        .all_declarations()
        .into_iter()
        .find(|unit| unit.fq_name() == fq_name)
        .unwrap_or_else(|| panic!("fixture declares {fq_name}"))
}

fn sorted_names(units: Vec<CodeUnit>) -> Vec<String> {
    let mut names: Vec<String> = units.iter().map(CodeUnit::fq_name).collect();
    names.sort();
    names
}

/// Exercise scoped descendant and subsequent ancestor answers together.
#[test]
#[brokk_bifrost_test_macros::hardwon("#2868: Mirai usage scans exceeded the 600-second probe cap")]
fn kotlin_descendants_and_ancestors_across_scopes() {
    let (_project, wild, analyzer) = fixture();
    let base = base_unit(&analyzer);

    let whole = sorted_names(analyzer.get_direct_descendants(&base).definite().to_vec());
    assert_eq!(
        whole,
        vec!["app.First".to_string(), "wild.Wildcard".to_string(),]
    );

    let uncancelled = CancellationToken::default();
    let excluded = BTreeSet::from([wild]);
    let excludes = |file: &ProjectFile| Ok(excluded.contains(file));
    let scope = DescendantIndexScope::excluding_sources(&uncancelled, &excludes);
    let production = sorted_names(
        analyzer
            .get_direct_descendants_within(&base, &scope)
            .expect("the production-only descendant index completes")
            .edges,
    );
    assert_eq!(
        production,
        vec!["app.First".to_string()],
        "the production-only variant excludes the rejected source's declarations"
    );

    let first = class_unit(&analyzer, "app.First");
    let warm_names = sorted_names(analyzer.get_direct_ancestors(&first).definite().to_vec());
    assert_eq!(warm_names, vec!["lib.Base", "lib.Contract"]);
}

// A generation may be warmed outside any policy capture. Each subsequent
// capture must inherit the receipt, rather than depending on a caller's parse.
#[test]
#[brokk_bifrost_test_macros::hardwon("#7496: Kotlin warm ancestor hits lost their build reads")]
fn ancestor_hits_replay_inputs_in_successive_captures() {
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    let (_project, _, analyzer) = fixture();
    let child = class_unit(&analyzer, "app.First");
    let expected = analyzer.get_direct_ancestors(&child).definite().to_vec();
    assert_eq!(expected.len(), 2);
    let (first, reads) = capture_query_reads(&analyzer, || {
        analyzer.get_direct_ancestors(&child).definite().to_vec()
    });
    let (second, second_reads) = capture_query_reads(&analyzer, || {
        analyzer.get_direct_ancestors(&child).definite().to_vec()
    });
    assert_eq!(first, expected);
    assert_eq!(second, expected);
    assert_eq!(reads.unattributed_reads(), 0);
    assert_eq!(second_reads.unattributed_reads(), 0);
    assert_eq!(reads.keys(), second_reads.keys());
    assert!(
        reads.keys().iter().any(|key| matches!(key,
            ReadKey::File { rel_path, .. } if rel_path.as_ref() == "lib/Library.kt"
        )),
        "warm hits retain the imported declarations: {reads:?}"
    );
}

/// Mixed JVM hierarchy receipts attest peer identities and invalidate on edits.
#[test]
fn mixed_jvm_hierarchy_reads_verify_and_invalidate_on_java_edit() {
    use brokk_bifrost_analysis::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        capture_query_reads,
    };
    let project = InlineTestProject::new()
        .file("Base.java", "public class Base {}")
        .file("Child.kt", "class Child : Base()")
        .build();
    let config = brokk_bifrost_analysis::test_support::no_host_jdk_config();
    let base = project.workspace_analyzer(config.clone());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&base);
    let analyzer = base.analyzer();
    let child = analyzer
        .all_declarations()
        .into_iter()
        .find(|u| u.fq_name() == "Child")
        .unwrap();
    let capture = || {
        capture_query_reads(analyzer, || {
            let provider = analyzer.type_hierarchy_provider().unwrap();
            let ancestors = provider.get_direct_ancestors(&child);
            assert!(
                ancestors.definite().iter().any(|u| u.fq_name() == "Base"),
                "{ancestors:?}"
            );
            provider.get_direct_descendants(&child)
        })
    };
    let (_, reads) = capture();
    let (_, warm) = capture();
    assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
    assert_eq!(warm.unattributed_reads(), 0, "{warm:?}");
    assert_eq!(reads.keys(), warm.keys());
    let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
                  keys: &[brokk_bifrost_analysis::analyzer::ReadKey]| {
        brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
            head,
            &ChangedFacts::between(&base, head),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    };
    assert_eq!(
        verify(&base, &reads.keys()),
        ReadVerdict::Unchanged,
        "{reads:?}"
    );
    assert_eq!(
        verify(&base, &warm.keys()),
        ReadVerdict::Unchanged,
        "{warm:?}"
    );
    project
        .file("Base.java")
        .write("public class Base { public int changed; }")
        .unwrap();
    let edited = project.workspace_analyzer(config);
    assert_ne!(verify(&edited, &warm.keys()), ReadVerdict::Unchanged);
}

/// An empty peer realm is attested and its first source invalidates both answers.
#[test]
fn kotlin_only_hierarchy_reads_verify_and_invalidate_on_first_scala_file() {
    use brokk_bifrost_analysis::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        capture_query_reads,
    };
    let project = InlineTestProject::new()
        .file("Base.kt", "open class Base\nclass Child : Base()")
        .build();
    let config = brokk_bifrost_analysis::test_support::no_host_jdk_config();
    let base = project.certified_workspace_analyzer(config.clone());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&base);
    let analyzer = base.analyzer();
    let child = analyzer
        .all_declarations()
        .into_iter()
        .find(|u| u.fq_name() == "Child")
        .unwrap();
    let capture = || {
        capture_query_reads(analyzer, || {
            let provider = analyzer.type_hierarchy_provider().unwrap();
            assert!(
                provider
                    .get_direct_ancestors(&child)
                    .definite()
                    .iter()
                    .any(|u| u.fq_name() == "Base")
            );
            provider.get_direct_descendants(&child)
        })
    };
    let (_, reads) = capture();
    let (_, warm) = capture();
    assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
    assert_eq!(reads.keys(), warm.keys());
    let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
                  keys: &[brokk_bifrost_analysis::analyzer::ReadKey]| {
        brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
            head,
            &ChangedFacts::between(&base, head),
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    };
    assert_eq!(
        verify(&base, &reads.keys()),
        ReadVerdict::Unchanged,
        "{reads:?}"
    );
    assert_eq!(
        verify(&base, &warm.keys()),
        ReadVerdict::Unchanged,
        "{warm:?}"
    );
    std::fs::write(project.root().join("New.scala"), "class New extends Child").unwrap();
    let edited = project.certified_workspace_analyzer(config);
    assert_ne!(verify(&edited, &warm.keys()), ReadVerdict::Unchanged);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18146: single-shot hierarchy queries reopened the native operation on every call"
)]
fn native_ancestor_memo_hits_within_request_and_expires() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Base.kt",
            "open class Base\ninterface Contract\nclass Child : Base(), Contract",
        )
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        KotlinAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    assert!(
        analyzer
            .tree_sitter_analyzer()
            .pinned_jvm_workspace_snapshots()
            .is_some()
    );
    let child = class_unit(analyzer, "Child");
    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
        CatalogOptions, SemanticPackCatalog,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
        SemanticModelActivationRequest, SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
        acquire_active_semantic_models,
    };
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        bifrost_version: semver::Version::new(0, 15, 1),
        approximate_standard_libraries: Vec::new(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let SemanticModelRuntimeOutcome::Ready { active, .. } = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &activation,
        &CancellationToken::new(),
    ) else {
        panic!("activation failed")
    };
    assert!(active.request_source().is_some());
    assert!(
        workspace
            .analyzer()
            .peek_active_semantic_model_snapshot()
            .unwrap()
            .active_models()
            .request_source()
            .is_some()
    );
    // This test exercises memo hits under stable inputs, independently of
    // other test threads publishing their own analyzer inputs.
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let memo = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    let provider = workspace.analyzer().type_hierarchy_provider().unwrap();
    let answer = provider.get_direct_ancestors(&child);
    assert_eq!(answer.edges.len(), 2);
    let statements = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let probe = rusqlite::Connection::open_in_memory().unwrap();
    let counter = statements.clone();
    let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
        &probe,
        std::sync::Arc::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        }),
    );
    // The pinned hit clones the recipe, reads key peeks, epoch and view stamp,
    // peeks the request memo and replays its receipt; none calls the store, so
    // no pooled connection can be checked out.
    assert_eq!(answer, provider.get_direct_ancestors(&child));
    let stats = memo.entries.stats();
    assert_eq!(
        (stats.evictions, stats.refused_admissions),
        (0, 0),
        "{stats:?}"
    );
    assert_eq!(statements.load(Ordering::Relaxed), 0);
    assert!(memo.hits.load(Ordering::Relaxed) > 0);
    drop(scope);
    assert_eq!(memo.entries.stats().entries, 0);
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let next = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    assert_eq!(answer, provider.get_direct_ancestors(&child));
    assert_eq!(next.hits.load(Ordering::Relaxed), 0);
    assert_eq!(answer, provider.get_direct_ancestors(&child));
    assert!(next.hits.load(Ordering::Relaxed) > 0);
    drop(scope);
}

#[test]
fn native_hierarchy_import_setup_is_shared_per_file_and_request() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("Many.kt", "open class Base\nclass A : Base()\nclass B : Base()\nclass C : Base()\nclass D : Base()\nclass E : Base()")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        KotlinAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    let units: Vec<_> = ["A", "B", "C", "D"]
        .iter()
        .map(|name| class_unit(analyzer, name))
        .collect();
    // This test exercises memo hits under stable inputs, independently of
    // other test threads publishing their own analyzer inputs.
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let memo = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestHierarchyImports>().unwrap();
    let provider = workspace.analyzer().type_hierarchy_provider().unwrap();
    for unit in &units {
        assert_eq!(provider.get_direct_ancestors(unit).edges.len(), 1);
    }
    assert_eq!(memo.hits.load(Ordering::Relaxed), units.len() - 1);
    let cap = crate::analyzer::jvm::native_hierarchy::IMPORT_SNAPSHOT_MAX_BYTES.min(
        analyzer
            .tree_sitter_analyzer()
            .active_query_request_registry()
            .unwrap()
            .owner()
            .capacity_bytes()
            / crate::analyzer::jvm::native_hierarchy::IMPORT_SNAPSHOT_BUDGET_DIVISOR,
    );
    assert!(memo.entries.stats().accounted_bytes <= cap);
    let stats = memo.entries.stats();
    assert_eq!(
        (stats.evictions, stats.refused_admissions),
        (0, 0),
        "{stats:?}"
    );
    memo.entries.evict_all_for_test();
    let after_explicit_eviction = memo.entries.stats().evictions;
    let fifth = class_unit(analyzer, "E");
    assert_eq!(provider.get_direct_ancestors(&fifth).edges.len(), 1);
    assert_eq!(memo.hits.load(Ordering::Relaxed), units.len() - 1);
    let stats = memo.entries.stats();
    assert_eq!(
        (stats.evictions, stats.refused_admissions),
        (after_explicit_eviction, 0),
        "{stats:?}"
    );
    assert_eq!(stats.entries, 1);
    assert!(memo.entries.stats().accounted_bytes <= cap);
    drop(scope);
    assert_eq!(memo.entries.stats().entries, 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18146: checking a pending model publication recorded a spurious Models read"
)]
fn native_ancestor_key_peeks_without_recording_reads() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("Child.kt", "class Child")
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    workspace.request_semantic_model_activation();
    let analyzer = resolve_analyzer::<KotlinAnalyzer>(workspace.analyzer()).unwrap();
    let child = class_unit(analyzer, "Child");
    assert!(matches!(workspace.analyzer().semantic_model_overlay_read(), brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelOverlayRead::Pending(_)));
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let (_, reads) = capture_query_reads(workspace.analyzer(), || {
        let recipe = crate::analyzer::jvm::selected_operation::SelectedJvmRecipe::new(
            analyzer.tree_sitter_analyzer(),
        )
        .unwrap();
        crate::analyzer::jvm::native_hierarchy::ancestor_key(
            analyzer.tree_sitter_analyzer(),
            workspace.analyzer(),
            &child,
            &recipe,
            scope.outer_request().id(),
        )
        .unwrap()
    });
    assert!(reads.keys().is_empty(), "{reads:?}");
    assert_eq!(reads.unattributed_reads(), 0);
    assert!(
        workspace
            .analyzer()
            .peek_active_semantic_model_snapshot()
            .is_none()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18452: JVM publication left a stale native ancestor memo key"
)]
fn native_ancestor_unbound_inventory_receipt_matches_unmemoized() {
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
        CatalogOptions, SemanticPackCatalog,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
        SemanticModelActivationRequest, SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
        acquire_active_semantic_models,
    };
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::new()
        .file("Base.kt", "open class Base")
        .file("Child.kt", "class Child : Base()")
        .build();
    let base = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&base);
    let analyzer = base.analyzer();
    let kotlin = resolve_analyzer::<KotlinAnalyzer>(analyzer).unwrap();
    let child = class_unit(kotlin, "Child");
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        bifrost_version: semver::Version::new(0, 15, 1),
        approximate_standard_libraries: Vec::new(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let SemanticModelRuntimeOutcome::Ready { .. } = acquire_active_semantic_models(
        analyzer,
        &catalog,
        None,
        &activation,
        &CancellationToken::new(),
    ) else {
        panic!("activation failed")
    };
    assert!(brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request().is_none());
    let provider = analyzer.type_hierarchy_provider().unwrap();
    let (uncached, uncached_reads) =
        capture_query_reads(analyzer, || provider.get_direct_ancestors(&child));
    let _scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let memo = kotlin.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    // Concurrent tests may publish unrelated inputs during the build. Such a
    // build is correctly refused by the epoch fence; retry until one observes
    // a stable epoch before checking the memo and its invalidation below.
    for _ in 0..16 {
        let before = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        assert_eq!(uncached, provider.get_direct_ancestors(&child));
        let after = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        if before == after {
            break;
        }
    }
    assert_eq!(memo.entries.stats().entries, 1);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        base.store().unwrap().as_ref(),
    );
    let generation = store.jvm_external_inventory_generation().unwrap();
    let types: Vec<brokk_bifrost_analysis::analyzer::semantic_model::TypeFact> = serde_json::from_value(serde_json::json!([{ "id": "other-owner", "name": "other.Provider", "type_kind": "class", "visibility": "public", "locator": {"kind": "artifact", "path": "other.jar", "symbol": "other.Provider"} }])).unwrap();
    store
        .publish_jvm_external_inventory_facts("other-provider".into(), &types, &[], true)
        .unwrap();
    assert!(store.jvm_external_inventory_generation().unwrap() > generation);
    // A foreign publication moves the input epoch, forcing a native rebuild.
    let misses = memo.misses.load(Ordering::Relaxed);
    let (rebuilt, reads) = capture_query_reads(analyzer, || provider.get_direct_ancestors(&child));
    assert_eq!(rebuilt, uncached);
    assert_eq!(memo.misses.load(Ordering::Relaxed), misses + 1);
    assert_eq!(memo.hits.load(Ordering::Relaxed), 0);
    assert_eq!(reads.keys(), uncached_reads.keys());
    assert_eq!(
        reads.unattributed_reads(),
        uncached_reads.unattributed_reads()
    );
}

#[test]
fn native_hierarchy_import_snapshot_sql_is_bounded_on_hit() {
    use crate::analyzer::jvm::native_hierarchy::{IMPORT_TEST_HOOK, ImportTestHook};
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Many.kt",
            "open class Base\nclass A : Base()\nclass B : Base()",
        )
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        KotlinAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    let units: Vec<_> = ["A", "B"]
        .iter()
        .map(|name| class_unit(analyzer, name))
        .collect();
    let statements = Arc::new(AtomicUsize::new(0));
    let probe = rusqlite::Connection::open_in_memory().unwrap();
    let counter = statements.clone();
    let _subscription = brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
        &probe,
        Arc::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = events.clone();
    IMPORT_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(ImportTestHook {
            disabled: false,
            fail_once: false,
            phase: Box::new(move |phase| {
                captured
                    .lock()
                    .unwrap()
                    .push((phase.to_owned(), statements.load(Ordering::Relaxed)))
            }),
        })
    });
    // This test exercises memo hits under stable inputs, independently of
    // other test threads publishing their own analyzer inputs.
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let provider = workspace.analyzer().type_hierarchy_provider().unwrap();
    for unit in &units {
        assert_eq!(provider.get_direct_ancestors(unit).edges.len(), 1);
    }
    IMPORT_TEST_HOOK.with(|hook| *hook.borrow_mut() = None);
    let memo = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestHierarchyImports>().unwrap();
    let stats = memo.entries.stats();
    assert_eq!(
        (stats.evictions, stats.refused_admissions),
        (0, 0),
        "{stats:?}"
    );
    drop(scope);
    let events = events.lock().unwrap();
    let phase = |name: &str| {
        events
            .iter()
            .filter(|(p, _)| p == name)
            .map(|(_, count)| *count)
            .collect::<Vec<_>>()
    };
    let starts = phase("start");
    let ends = phase("end");
    let restore_start = phase("restore_start");
    let restore_end = phase("restore_end");
    assert_eq!(
        (
            starts.len(),
            ends.len(),
            restore_start.len(),
            restore_end.len()
        ),
        (2, 2, 1, 1),
        "{events:?}"
    );
    assert_eq!(restore_end[0] - restore_start[0], 1, "{events:?}");
    assert_eq!(
        restore_start[0] - starts[1] + ends[1] - restore_end[0],
        0,
        "{events:?}"
    );
    assert!(ends[0] - starts[0] > 1, "{events:?}");
}

#[test]
fn native_hierarchy_import_gap_receipts_match_cold_for_each_class() {
    use crate::analyzer::jvm::native_hierarchy::{IMPORT_TEST_HOOK, ImportTestHook};
    use brokk_bifrost_analysis::analyzer::{capture_query_reads, i_analyzer::AnalyzerQueryScope};
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Many.kt",
            "import missing.Unknown\nopen class Base\nclass A : Base()\nclass B : Base()",
        )
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        KotlinAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    let units: Vec<_> = ["A", "B"]
        .iter()
        .map(|name| class_unit(analyzer, name))
        .collect();
    let provider = workspace.analyzer().type_hierarchy_provider().unwrap();
    IMPORT_TEST_HOOK.with(|h| {
        *h.borrow_mut() = Some(ImportTestHook {
            disabled: true,
            fail_once: false,
            phase: Box::new(|_| {}),
        })
    });
    let cold: Vec<_> = units
        .iter()
        .map(|unit| {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                workspace.analyzer(),
                || {
                    capture_query_reads(workspace.analyzer(), || {
                        provider.get_direct_ancestors(unit)
                    })
                },
            )
        })
        .collect();
    IMPORT_TEST_HOOK.with(|h| h.borrow_mut().as_mut().unwrap().disabled = false);
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let memo = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestHierarchyImports>().unwrap();
    for (unit, ((expected, reads), receipt)) in units.iter().zip(cold.iter()) {
        let ((answer, actual), actual_receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                workspace.analyzer(),
                || {
                    capture_query_reads(workspace.analyzer(), || {
                        provider.get_direct_ancestors(unit)
                    })
                },
            );
        assert_eq!(
            actual_receipt.incomplete_reasons(),
            receipt.incomplete_reasons()
        );
        assert_eq!(&answer, expected);
        assert_eq!(actual.keys(), reads.keys());
        assert_eq!(actual.unattributed_reads(), reads.unattributed_reads());
    }
    assert_eq!(memo.hits.load(Ordering::Relaxed), 1);
    drop(scope);
    IMPORT_TEST_HOOK.with(|h| *h.borrow_mut() = None);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18146: an import store failure must not be retained as a hierarchy answer"
)]
fn native_hierarchy_import_store_failure_is_not_retained() {
    use crate::analyzer::jvm::native_hierarchy::{IMPORT_TEST_HOOK, ImportTestHook};
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Many.kt",
            "open class Base\nclass A : Base()\nclass B : Base()",
        )
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        KotlinAnalyzer,
    >(workspace.analyzer())
    .unwrap();
    let units: Vec<_> = ["A", "B"]
        .iter()
        .map(|name| class_unit(analyzer, name))
        .collect();
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let memo = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestHierarchyImports>().unwrap();
    IMPORT_TEST_HOOK.with(|h| {
        *h.borrow_mut() = Some(ImportTestHook {
            disabled: false,
            fail_once: true,
            phase: Box::new(|_| {}),
        })
    });
    let ancestors = analyzer.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    let provider = workspace.analyzer().type_hierarchy_provider().unwrap();
    let (_, failure) =
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            workspace.analyzer(),
            || provider.get_direct_ancestors(&units[0]),
        );
    assert!(!failure.incomplete_reasons().is_empty());
    assert_eq!(memo.entries.stats().entries, 0);
    assert_eq!(ancestors.entries.stats().entries, 0);
    assert_eq!(ancestors.misses.load(Ordering::Relaxed), 1);
    provider.get_direct_ancestors(&units[0]);
    assert_eq!(ancestors.misses.load(Ordering::Relaxed), 2);
    assert_eq!(ancestors.hits.load(Ordering::Relaxed), 0);
    assert_eq!(provider.get_direct_ancestors(&units[1]).edges.len(), 1);
    assert_eq!(memo.hits.load(Ordering::Relaxed), 1);
    assert_eq!(memo.entries.stats().entries, 1);
    IMPORT_TEST_HOOK.with(|h| *h.borrow_mut() = None);
    drop(scope);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19191: missing export dropped an internal parent access gap"
)]
fn issue_19191_imported_parent_shapes() {
    use crate::analyzer::jvm::selected_operation::{
        SelectedJvmOperationOutcome, SelectedJvmRecipe,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::jvm_demand::JvmForwardOperationContext;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::*;
    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
    use brokk_bifrost_resolution::resolution::{ClassifiedSupertypeKind, ResolutionCompletion};
    use brokk_bifrost_resolution::resolution::{
        SelectedFactOperationBlueprintConstruction, SelectedResolutionContextValidationOutcome,
    };
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("com/example/dao/UserDao.kt", "package com.example.dao\ninternal interface UserDao")
        .file("com/example/dao/impl/UserDaoImpl.kt", "package com.example.dao.impl\nimport com.example.dao.UserDao\ninternal class UserDaoImpl internal constructor() : UserDao")
        .file("com/example/service/UserService.kt", "package com.example.service\ninternal interface UserService")
        .file("com/example/service/impl/UserServiceImpl.kt", "package com.example.service.impl\nimport com.example.service.UserService\ninternal final class UserServiceImpl internal constructor(private val n: Int) : UserService")
        .file("lib/StatementIterator.kt", "package lib\ninternal abstract class StatementIterator<A, B>(protected val n: Int) { protected abstract fun item(): B }")
        .file("app/Explain.kt", "package app\nimport lib.StatementIterator\nopen class Explain { private class ResultIterator(n: Int) : StatementIterator<String, Int>(n) { override fun item(): Int = n } }")
        .file("com/example/dao/impl/AliasImpl.kt", "package com.example.dao.impl\nimport com.example.dao.UserDao as Dao\ninternal class AliasImpl : Dao")
        .file("lib/Public.kt", "package lib\ninterface Public")
        .file("app/PublicChild.kt", "package app\nimport lib.Public\nclass PublicChild : Public")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = workspace.analyzer();
    let provider = analyzer.type_hierarchy_provider().unwrap();
    let units: Vec<_> = analyzer.all_declarations().collect();
    for name in [
        "com.example.dao.impl.AliasImpl",
        "com.example.dao.impl.UserDaoImpl",
        "com.example.service.impl.UserServiceImpl",
        "app.Explain.ResultIterator",
        "app.PublicChild",
    ] {
        let unit = units.iter().find(|u| u.fq_name() == name).unwrap();
        let kotlin = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            KotlinAnalyzer,
        >(analyzer)
        .unwrap();
        let recipe = SelectedJvmRecipe::new(kotlin.tree_sitter_analyzer()).unwrap();
        let cancellation = CancellationToken::new();
        let SelectedJvmOperationOutcome::Ready(selected_operation) =
            recipe.open(&cancellation).unwrap()
        else {
            panic!("selected JVM operation")
        };
        let operation: &dyn JvmSelectedOperation<'_> = &*selected_operation;
        let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
        let jvm_context::JvmImportContext::Ready {
            context,
            scoped_gaps,
            ..
        } = operation
            .jvm_import_context(Language::Kotlin, &path, &cancellation)
            .unwrap()
        else {
            panic!("import context")
        };
        let SelectedResolutionContextValidationOutcome::Ready(context) = operation
            .prepare_context(*context, &cancellation, &SelectedResolutionContextMetrics)
            .unwrap()
        else {
            panic!("prepare context")
        };
        let SelectedFactOperationBlueprintConstruction::Ready(blueprint) =
            operation.collect_blueprint(context, &cancellation).unwrap()
        else {
            panic!("collect blueprint")
        };
        let lexical = operation.lexical_source();
        let typed = operation.typed_source();
        let session = ResolutionSession::unbounded();
        let LocatedSemantic::Found(definition) = operation
            .selected_hierarchy_definition(unit, &cancellation, &session)
            .unwrap()
        else {
            panic!("selected definition")
        };
        operation.with_jvm_hierarchy_query(JvmForwardOperationContext {
            storage_language: "kotlin", blueprint: blueprint.as_ref(), caller_path: &path,
            import_gaps: &scoped_gaps, lexical: &*lexical, typed: &*typed,
            cancellation: &cancellation, session: &session,
        }, |query| {
            let raw = query.jvm_direct_supertype_answer(definition)?;
            let parents: Vec<_> = raw.parents.iter().filter(|parent| parent.kind != Some(ClassifiedSupertypeKind::ImplicitSuperclass)).collect();
            assert_eq!(parents.len(), 1, "{name}: {raw:?}");
            let parent = parents[0];
            if name == "app.PublicChild" {
                assert_eq!(parent.targets.len(), 1, "{raw:?}");
                assert_eq!(parent.completion, ResolutionCompletion::Complete, "{raw:?}");
            } else {
                assert!(parent.targets.is_empty(), "{raw:?}");
                let ResolutionCompletion::Incomplete(reasons) = &parent.completion else { panic!("{name}: {raw:?}") };
                assert!(reasons.iter().any(|reason| match reason {
                    brokk_bifrost_resolution::resolution::ResolutionIncompleteReason::UnsupportedSemantic(id) => operation.context_identities().named_reason(*id).is_some_and(|(name, detail)| name == "jvm-import-member-access-gap" && detail.contains("java-import-declaration-visibility-open")),
                    _ => false,
                }), "{name}: {raw:?}");
            }
            Ok(())
        }).unwrap();
        drop(typed);
        drop(lexical);
        drop(blueprint);
        drop(selected_operation);
        let answer = provider.get_direct_ancestors(unit);
        if name == "app.PublicChild" {
            assert!(
                answer
                    .edges
                    .iter()
                    .any(|unit| unit.fq_name() == "lib.Public"),
                "{answer:?}"
            );
        } else {
            assert!(!answer.open.is_empty(), "{answer:?}");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18146: cross-root hierarchy gaps repeatedly rebuilt the same answer in one request"
)]
fn native_ancestor_content_gap_replays_within_request() {
    use brokk_bifrost_analysis::analyzer::{
        capture_query_reads,
        i_analyzer::{AnalyzerQueryScope, QueryReadReceipt},
    };
    use brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason;
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "core/src/main/kotlin/lib/Base.kt",
            "package lib\nopen class Base",
        )
        .file(
            "tests/src/main/kotlin/app/Child.kt",
            "package app\nimport lib.Base\nclass Child : Base()",
        )
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
    let analyzer = workspace.analyzer();
    let kotlin =
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<KotlinAnalyzer>(
            analyzer,
        )
        .unwrap();
    let child = class_unit(kotlin, "app.Child");
    let provider: &dyn TypeHierarchyProvider = kotlin;
    crate::analyzer::jvm::native_hierarchy::HIERARCHY_TEST_REASONS
        .with(|reasons| reasons.borrow_mut().clear());
    let (cold, cold_receipt) = QueryReadReceipt::capture(analyzer, || {
        capture_query_reads(analyzer, || provider.get_direct_ancestors(&child))
    });
    assert!(
        cold.0.open.iter().any(|reason| matches!(
            reason,
            HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
        )),
        "{:?}",
        cold.0
    );
    let reasons = crate::analyzer::jvm::native_hierarchy::HIERARCHY_TEST_REASONS
        .with(|reasons| std::mem::take(&mut *reasons.borrow_mut()));
    assert!(reasons.contains(&"java-source-access-open"), "{reasons:?}");
    let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
    let scope = AnalyzerQueryScope::new(analyzer);
    let memo = kotlin.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    let (built, built_receipt) = QueryReadReceipt::capture(analyzer, || {
        capture_query_reads(analyzer, || provider.get_direct_ancestors(&child))
    });
    assert_eq!(memo.entries.stats().entries, 1);
    let (hit, hit_receipt) = QueryReadReceipt::capture(analyzer, || {
        capture_query_reads(analyzer, || provider.get_direct_ancestors(&child))
    });
    assert_eq!(memo.hits.load(Ordering::Relaxed), 1);
    for (actual, receipt) in [(&built, &built_receipt), (&hit, &hit_receipt)] {
        assert_eq!(actual.0, cold.0);
        assert_eq!(actual.1.keys(), cold.1.keys());
        assert_eq!(actual.1.unattributed_reads(), cold.1.unattributed_reads());
        assert_eq!(
            receipt.incomplete_reasons(),
            cold_receipt.incomplete_reasons()
        );
    }
    drop(scope);
    let scope = AnalyzerQueryScope::new(analyzer);
    let next = kotlin.tree_sitter_analyzer().active_query_request_memo::<crate::analyzer::jvm::native_hierarchy::RequestNativeAncestors>().unwrap();
    assert_eq!(provider.get_direct_ancestors(&child), cold.0);
    assert_eq!(next.hits.load(Ordering::Relaxed), 0);
    assert_eq!(next.misses.load(Ordering::Relaxed), 1);
    drop(scope);
}
