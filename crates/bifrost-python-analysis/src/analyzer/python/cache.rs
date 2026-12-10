use crate::analyzer::python::*;

use brokk_bifrost_core::analyzer::usages::model::ImportBinder;

use brokk_bifrost_core::analyzer::usages::model::ImportBinding;
use std::mem::size_of;
use std::sync::Arc;

#[derive(Clone, Eq, Hash, PartialEq)]
pub(crate) struct PythonClassMutationKey {
    identity_groups: Arc<[Arc<[String]>]>,
    member: String,
}

impl PythonClassMutationKey {
    pub(crate) fn new(identity_groups: &[Vec<&str>], member: &str) -> Self {
        let mut identity_groups = identity_groups
            .iter()
            .map(|group| {
                let mut identities = group
                    .iter()
                    .map(|identity| (*identity).to_owned())
                    .collect::<Vec<_>>();
                identities.sort_unstable();
                identities.dedup();
                Arc::<[String]>::from(identities)
            })
            .collect::<Vec<_>>();
        identity_groups.sort_unstable_by(|left, right| left.as_ref().cmp(right.as_ref()));
        identity_groups.dedup_by(|left, right| left.as_ref() == right.as_ref());
        Self {
            identity_groups: identity_groups.into(),
            member: member.to_owned(),
        }
    }
}

pub(crate) type PythonClassMutationCache =
    brokk_bifrost_analysis::analyzer::common::BudgetedReplayingCache<PythonClassMutationKey, bool>;
pub(crate) fn build_python_class_mutation_cache(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> PythonClassMutationCache {
    PythonClassMutationCache::with_byte_cap(
        budget,
        "python.class_member_mutation_free",
        4 * 1024 * 1024,
        |key| {
            std::mem::size_of_val(key.identity_groups.as_ref())
                + key.member.capacity()
                + key
                    .identity_groups
                    .iter()
                    .map(|group| {
                        std::mem::size_of_val(group.as_ref())
                            + group.iter().map(String::capacity).sum::<usize>()
                    })
                    .sum::<usize>()
        },
    )
}

pub(crate) fn weight_import_binder(_key: &ProjectFile, value: &Arc<ImportBinder>) -> u32 {
    let bindings_size = value
        .bindings
        .iter()
        .map(|(local_name, binding)| {
            local_name.len()
                + binding.module_specifier.len()
                + binding
                    .namespace_imported_module
                    .as_deref()
                    .map_or(0, str::len)
                + binding.imported_name.as_deref().map_or(0, str::len)
                + size_of::<ImportBinding>()
        })
        .sum::<usize>();
    (bindings_size + size_of::<ImportBinder>()).min(u32::MAX as usize) as u32
}

pub(crate) fn read_budgeted_memo<K, V>(
    analyzer: &PythonAnalyzer,
    memo: &brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<K, V>,
    key: K,
    build: impl FnOnce() -> Arc<V>,
    weight: impl Fn(&K, &Arc<V>) -> u32,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<V>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let value = memo.read(&memo_attribution(analyzer), |region, capture| {
        let entry = if let Some(entry) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(region, &key) {
            entry
        } else {
            #[allow(clippy::result_large_err)]
            let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(analyzer, || {
                brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(analyzer, || {
                    capture.build(|| {
                        let value = build();
                        let bytes = weight(&key, &value) as usize;
                        let value = Arc::try_unwrap(value).ok().expect("memo builder returns a uniquely owned value");
                        Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(memo.budget(), value, bytes))
                    })
                })
            });
            match attempt {
                Ok(entry) => memo.retain_entry(region, key, entry),
                Err(entry) => { receipt.replay(); Arc::new(entry) }
            }
        };
        Ok::<_, std::convert::Infallible>(entry)
    }).expect("infallible memo read");
    Arc::clone(&value)
}

pub(crate) fn syntax_memo<V: Send + Sync + 'static>(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    name: &'static str,
) -> brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<ProjectFile, V> {
    brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_entry_cap(
        budget,
        name,
        Some(128),
        |file: &ProjectFile| {
            brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file)
        },
    )
}

pub(crate) fn read_optional_memo<K, V>(
    analyzer: &PythonAnalyzer,
    memo: &brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<K, V>,
    key: K,
    build: impl FnOnce() -> Option<Arc<V>>,
    weight: impl Fn(&K, &Arc<V>) -> u32,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let value = memo.read(&memo_attribution(analyzer), |region, capture| {
        if let Some(entry) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(region, &key) { return Ok(entry); }
        #[allow(clippy::result_large_err)]
        let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(analyzer, || {
            brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(analyzer, || {
                capture.try_build(|| {
                    let value = build().ok_or(())?;
                    let bytes = weight(&key, &value) as usize;
                    let value = Arc::try_unwrap(value).ok().expect("memo builder returns a uniquely owned value");
                    Ok::<_, ()>(Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(memo.budget(), value, bytes)))
                })
            })
        });
        match attempt {
            Ok(Ok(entry)) => Ok(memo.retain_entry(region, key, entry)),
            Err(Ok(entry)) => { receipt.replay(); Ok(Arc::new(entry)) },
            Ok(Err(())) | Err(Err(())) => { receipt.replay(); Err(()) },
        }
    }).ok()?;
    Some(Arc::clone(&value))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::python::cache::*;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    fn identical_python_source_at_distinct_paths_keeps_distinct_facts() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_python::source_facts::PythonSourceFactProvider;
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", "class Widget: pass\n")
            .file("nested/b.py", "class Widget: pass\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        analyzer.isolate_input_epoch_for_test();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let first = analyzer
            .python_source_facts(scope.token(), &fixture.file("a.py"), &|| true)
            .unwrap();
        let second = analyzer
            .python_source_facts(scope.token(), &fixture.file("nested/b.py"), &|| true)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(
            &first,
            &analyzer
                .python_source_facts(scope.token(), &fixture.file("a.py"), &|| true)
                .unwrap()
        ));
    }

    #[test]
    fn reprojected_views_keep_mutation_proofs_separate() {
        let root = tempfile::tempdir().expect("project root");
        let other = tempfile::tempdir().expect("other root");
        ProjectFile::new(root.path(), "module.py")
            .write("class Widget: pass\n")
            .expect("first branch");
        ProjectFile::new(other.path(), "module.py")
            .write("class Widget:\n    run = 1\n")
            .expect("other branch");
        let analyzer = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        let view = analyzer.clone_with_project(Arc::new(TestProject::new(
            other.path().to_path_buf(),
            Language::Python,
        )));
        let groups = vec![vec!["module.Widget"]];
        assert!(analyzer.cached_class_member_mutation_free(&groups, "run", || Some(true)));
        assert!(!view.cached_class_member_mutation_free(&groups, "run", || Some(false)));
        assert!(analyzer.cached_module_member_mutation_free("module", "value", || Some(true)));
        assert!(!view.cached_module_member_mutation_free("module", "value", || Some(false)));
    }

    #[test]
    #[hardwon("#4598: constructor member lookups repeated the same full-workspace mutation scan")]
    fn class_mutation_scan_cache_keys_sorted_inputs_and_resets_on_update() {
        let root = tempfile::tempdir().expect("temporary project root");
        let file = ProjectFile::new(root.path(), "module.py");
        file.write("class Widget: pass\n")
            .expect("write Python fixture");
        let analyzer = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        analyzer.isolate_input_epoch_for_test();
        let identity_groups = vec![
            vec!["pkg.Widget", "alias.Widget"],
            vec!["pkg.Other", "other"],
        ];
        let reordered_groups = vec![
            vec!["other", "pkg.Other"],
            vec!["alias.Widget", "pkg.Widget"],
        ];
        let changed_groups = vec![
            vec!["pkg.Widget", "alias.Widget"],
            vec!["pkg.Renamed", "other"],
        ];
        let scans = AtomicUsize::new(0);

        assert!(
            analyzer.cached_class_member_mutation_free(&identity_groups, "run", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(true)
            },)
        );
        assert!(
            analyzer.cached_class_member_mutation_free(&reordered_groups, "run", || panic!(
                "permuted identity groups must reuse the full-workspace scan"
            ),)
        );
        assert_eq!(1, scans.load(Ordering::Relaxed));

        assert!(
            !analyzer.cached_class_member_mutation_free(&changed_groups, "run", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(false)
            },)
        );
        assert!(
            !analyzer.cached_class_member_mutation_free(&changed_groups, "run", || panic!(
                "the cached negative proof must be reused"
            ),)
        );
        assert_eq!(2, scans.load(Ordering::Relaxed));

        assert!(
            !analyzer.cached_class_member_mutation_free(&identity_groups, "close", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(false)
            },)
        );
        assert_eq!(3, scans.load(Ordering::Relaxed));

        file.write("class Widget:\n    pass\n")
            .expect("update Python fixture");
        let updated = analyzer.update(&std::collections::BTreeSet::from([file]));
        assert!(
            updated.cached_class_member_mutation_free(&identity_groups, "run", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(true)
            },)
        );
        assert_eq!(4, scans.load(Ordering::Relaxed));
    }

    #[test]
    #[hardwon(
        "#4622: repeated module-global class reads must reuse the bounded cross-file write scan"
    )]
    fn module_member_mutation_scan_cache_is_bounded_by_generation_and_name() {
        let root = tempfile::tempdir().expect("temporary project root");
        let file = ProjectFile::new(root.path(), "module.py");
        file.write("value = object()\n")
            .expect("write Python fixture");
        let analyzer = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        analyzer.isolate_input_epoch_for_test();
        let scans = AtomicUsize::new(0);

        assert!(
            analyzer.cached_module_member_mutation_free("module", "value", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(true)
            })
        );
        assert!(
            analyzer.cached_module_member_mutation_free("module", "value", || panic!(
                "the same module and name must reuse its completed scan"
            ))
        );
        assert_eq!(1, scans.load(Ordering::Relaxed));

        assert!(
            !analyzer.cached_module_member_mutation_free("module", "other", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(false)
            })
        );
        assert!(
            !analyzer.cached_module_member_mutation_free("module", "other", || panic!(
                "a completed open result must be memoized"
            ))
        );
        assert_eq!(2, scans.load(Ordering::Relaxed));

        assert!(!analyzer.cached_module_member_mutation_free("module", "retry", || None));
        assert!(
            analyzer.cached_module_member_mutation_free("module", "retry", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(true)
            })
        );
        assert_eq!(3, scans.load(Ordering::Relaxed));

        file.write("value = object()\n# updated\n")
            .expect("update Python fixture");
        let updated = analyzer.update(&std::collections::BTreeSet::from([file]));
        assert!(
            updated.cached_module_member_mutation_free("module", "value", || {
                scans.fetch_add(1, Ordering::Relaxed);
                Some(true)
            })
        );
        assert_eq!(4, scans.load(Ordering::Relaxed));
    }
    #[test]
    #[hardwon(
        "ddf65ec23b34: repeated graph queries rebuilt generation-stable Python binding facts"
    )]
    fn module_binding_timeline_is_reused_within_index_generation() {
        let root = tempfile::tempdir().expect("temporary project root");
        let file = ProjectFile::new(root.path(), "consumer.py");
        file.write("value = 0\n")
            .expect("write syntax memo fixture");
        let index = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        index.isolate_input_epoch_for_test();
        let first = index.module_binding_timeline(&file, &mut || {
            brokk_bifrost_python::usage_index::ModuleBindingTimeline::from_iter([(
                "target".to_string(),
                vec![brokk_bifrost_python::usage_index::ModuleBindingEvent {
                    visible_from: 12,
                    conditional: false,
                    kind: brokk_bifrost_python::usage_index::ModuleBindingEventKind::Other,
                }],
            )])
        });
        let second = index.module_binding_timeline(&file, &mut || {
            panic!("cached timeline should avoid rebuilding the file")
        });

        assert!(Arc::ptr_eq(&first, &second));

        let first_facts = index
            .scope_facts(&file, &mut || {
                Some(brokk_bifrost_python::usage_index::PythonScopeFacts::default())
            })
            .unwrap();
        let second_facts = index
            .scope_facts(&file, &mut || {
                panic!("cached scope facts should avoid rebuilding the file")
            })
            .unwrap();
        assert!(Arc::ptr_eq(&first_facts, &second_facts));
    }
}

#[cfg(test)]
mod retention_budget_tests {
    use brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn evicted_python_mutation_result_stays_charged_until_last_holder_drops() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = budget.accounted_bytes();
        let cache = BudgetedKeyedCache::with_entry_cap(
            &budget,
            "python.test_mutation",
            Some(8),
            |key: &String| key.capacity(),
            |_| 0,
        );
        let answer = cache.insert("module.value".to_owned(), true);
        cache.region().evict_all_for_test();
        assert!(budget.accounted_bytes() > baseline);
        drop(cache);
        assert!(budget.accounted_bytes() > baseline);
        drop(answer);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), baseline);
    }
}
