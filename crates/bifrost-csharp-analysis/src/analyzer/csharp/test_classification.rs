//! Generation-wide C# runnable-test classification.
//!
//! C# test runners inherit attributed virtual methods. A concrete provider
//! suite may therefore contain no local `[Fact]` even though its base
//! declaration makes it runnable. The file graph needs that fact in bulk: a
//! per-file parser can identify the type that directly owns a runner method,
//! and this module propagates those owner identities through the structured
//! C# type hierarchy without invoking the interactive definition resolver.

use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};

use crate::analyzer::csharp::CSharpAnalyzer;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::HierarchyDeclarationFacts;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_csharp::graph_support::{
    first_logical_type_fqn, logical_type_count, supertype_candidates_with_lookups,
    visible_type_candidates_with_lookups,
};
use brokk_bifrost_csharp::imports::{csharp_using_alias_from_import, csharp_using_namespace};
use brokk_bifrost_csharp::syntax::{csharp_arity_preserving_full_name, csharp_normalize_full_name};
use std::collections::VecDeque;
use std::sync::Arc;

impl CSharpAnalyzer {
    pub(crate) fn hierarchy_test_files(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
                HashSet<ProjectFile>,
            >,
        >,
    > {
        self.memo_caches.hierarchy_test_files.read(
            &memo_attribution(self),
            |hierarchy_test_files_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell_on_dedicated_pool(
                    self,
                    hierarchy_test_files_memo,
                    || self.fenced_global_using_full(|| {
                        #[cfg(test)]
                        self.memo_caches.hierarchy_test_build_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(mut facts) = self
                            .inner
                            .hierarchy_declaration_facts_by_kind(CodeUnitType::Class)
                        else {
                            return HashSet::default();
                        };
                        if self
                            .inner
                            .hydrate_hierarchy_declaration_facts(&mut facts)
                            .is_none()
                        {
                            return directly_classified_files(&facts);
                        }
                        inherited_test_files(&facts)
                    }),
                )
            },
            |_| AuthorityInputs::SourceOf(&[brokk_bifrost_core::analyzer::model::Language::CSharp]),
        )
    }
}

fn directly_classified_files(facts: &[HierarchyDeclarationFacts]) -> HashSet<ProjectFile> {
    facts
        .iter()
        .filter(|fact| fact.in_test_region)
        .map(|fact| fact.declaration.source().clone())
        .collect()
}

fn inherited_test_files(facts: &[HierarchyDeclarationFacts]) -> HashSet<ProjectFile> {
    let mut types_by_normalized_fqn: HashMap<String, Vec<CodeUnit>> = HashMap::default();
    let mut declared_namespaces = HashSet::default();
    let mut global_namespaces = Vec::new();
    let mut global_aliases = HashMap::default();
    for fact in facts {
        types_by_normalized_fqn
            .entry(csharp_normalize_full_name(&fact.declaration.fq_name()))
            .or_default()
            .push(fact.declaration.clone());
        if !fact.declaration.package_name().is_empty() {
            declared_namespaces.insert(fact.declaration.package_name().to_string());
        }
        for import in fact.imports.iter().filter(|import| import.is_global) {
            if let Some(namespace) = csharp_using_namespace(import) {
                global_namespaces.push(namespace);
            }
            if let Some((alias, target)) = csharp_using_alias_from_import(import) {
                global_aliases.entry(alias).or_insert(target);
            }
        }
    }
    for declarations in types_by_normalized_fqn.values_mut() {
        declarations.sort();
        declarations.dedup();
    }
    global_namespaces.sort();
    global_namespaces.dedup();

    let candidates_for_fqn = |fqn: &str| {
        let normalized = csharp_normalize_full_name(fqn);
        let arity_key = csharp_arity_preserving_full_name(fqn);
        types_by_normalized_fqn
            .get(&normalized)
            .into_iter()
            .flatten()
            .filter(|candidate| {
                csharp_arity_preserving_full_name(&candidate.fq_name()) == arity_key
            })
            .cloned()
            .collect::<Vec<_>>()
    };

    let mut descendants_by_ancestor: HashMap<String, HashSet<String>> = HashMap::default();
    for fact in facts {
        if fact.raw_supertypes.is_empty() {
            continue;
        }
        let mut aliases = global_aliases.clone();
        let mut file_namespaces = Vec::new();
        for import in fact.imports.iter().filter(|import| !import.is_global) {
            if let Some(namespace) = csharp_using_namespace(import) {
                file_namespaces.push(namespace);
            }
            if let Some((alias, target)) = csharp_using_alias_from_import(import) {
                aliases.insert(alias, target);
            }
        }
        file_namespaces.sort();
        file_namespaces.dedup();
        let aliases = Arc::new(aliases);
        let namespace = fact.declaration.package_name().to_string();

        for raw_supertype in fact.raw_supertypes.iter() {
            let mut enclosing_candidates = |fqn: &str| Some(candidates_for_fqn(fqn));
            let mut visible_candidates = |name: &str| {
                visible_type_candidates_with_lookups(
                    name,
                    true,
                    &mut || Some(Arc::clone(&aliases)),
                    &mut || Some(namespace.clone()),
                    &mut || Some(file_namespaces.clone()),
                    &mut || Some(global_namespaces.clone()),
                    &mut |candidate_namespace| declared_namespaces.contains(candidate_namespace),
                    &mut |fqn| Some(candidates_for_fqn(fqn)),
                )
            };
            let candidates = supertype_candidates_with_lookups(
                &fact.declaration.fq_name(),
                raw_supertype,
                &mut enclosing_candidates,
                &mut visible_candidates,
            );
            if logical_type_count(&candidates) != 1 {
                continue;
            }
            let Some(ancestor) = first_logical_type_fqn(&candidates) else {
                continue;
            };
            let descendant = fact.declaration.fq_name();
            if ancestor != descendant {
                descendants_by_ancestor
                    .entry(ancestor)
                    .or_default()
                    .insert(descendant);
            }
        }
    }

    let mut reached_types = facts
        .iter()
        .filter(|fact| fact.in_test_region)
        .map(|fact| fact.declaration.fq_name())
        .collect::<HashSet<_>>();
    let mut queue = reached_types.iter().cloned().collect::<VecDeque<_>>();
    while let Some(ancestor) = queue.pop_front() {
        let Some(descendants) = descendants_by_ancestor.get(&ancestor) else {
            continue;
        };
        for descendant in descendants {
            if reached_types.insert(descendant.clone()) {
                queue.push_back(descendant.clone());
            }
        }
    }

    facts
        .iter()
        .filter(|fact| reached_types.contains(&fact.declaration.fq_name()))
        .map(|fact| fact.declaration.source().clone())
        .collect()
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::Ordering;

    #[test]
    #[hardwon(
        "#19398: an unseen conditional branch rebuilt the hierarchy classifier for every file"
    )]
    fn incomplete_hierarchy_is_built_once_and_replayed_across_requests() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .file("A.cs", "class A {}")
            .file("B.cs", "class B {}")
            .file("C.cs", "class C {}")
            .file("D.cs", "class D {}")
            .file("E.cs", "class E {}")
            .file("F.cs", "class F {}")
            .file("G.cs", "class G {}")
            .file("H.cs", "class H {}")
            .file("I.cs", "class I {}")
            .file("J.cs", "class J {}")
            .file("K.cs", "class K {}")
            .file("L.cs", "class L {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cold = CSharpAnalyzer::from_project(fixture.project().clone());
        let observe = |analyzer: &CSharpAnalyzer| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let answers = [
                "A.cs", "B.cs", "C.cs", "D.cs", "E.cs", "F.cs", "G.cs", "H.cs", "I.cs", "J.cs",
                "K.cs", "L.cs",
            ]
            .map(|path| analyzer.contains_tests(&fixture.file(path)));
            (answers, scope.captured_read_incompleteness())
        };
        let first = observe(&analyzer);
        assert!(
            format!("{:?}", first.1).contains("csharp_conditional_branch_unseen"),
            "{:?}",
            first.1
        );
        assert_eq!(observe(&analyzer), first);
        assert_eq!(observe(&cold), first);
        assert_eq!(
            analyzer
                .memo_caches
                .hierarchy_test_build_count
                .load(Ordering::Relaxed),
            1
        );
    }
    #[test]
    fn dedicated_wave_shares_concurrent_build_and_replays_gap() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::common::{
            BudgetedArcCell, replayable_budgeted_arc_cell_on_dedicated_pool,
        };
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cell = BudgetedArcCell::new_replayable(
            analyzer.inner.analyzer_store().retention_budget(),
            "19398.concurrent",
            |_| 0,
        );
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();
        let results = pool.install(|| {
            use rayon::prelude::*;
            (0..8)
                .into_par_iter()
                .map(|_| {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    let answer =
                        replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
                            builds.fetch_add(1, Ordering::Relaxed);
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            analyzer.record_query_incomplete(
                                QueryReadIncomplete::SemanticEvidenceGap("stable gap".into()),
                            );
                            42
                        });
                    (*answer.value(), scope.captured_read_incompleteness())
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        assert!(results.iter().all(|result| result == &results[0]));
        assert_eq!(results[0].0, 42);
        assert!(!results[0].1.is_empty());
    }

    #[test]
    fn dedicated_wave_does_not_retain_cancelled_build() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::common::{
            BudgetedArcCell, replayable_budgeted_arc_cell_on_dedicated_pool,
        };
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cell = BudgetedArcCell::new_replayable(
            analyzer.inner.analyzer_store().retention_budget(),
            "19398.cancel",
            |_| 0,
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let first = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            1
        });
        assert_eq!(*first.value(), 1);
        assert!(
            scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::Cancelled)
        );
        assert!(cell.get().is_none());
        drop(scope);
        let second = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || 2);
        assert_eq!(*second.value(), 2);
    }
    #[test]
    fn dedicated_wave_rebuilds_after_provider_failure_and_budget_refusal() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::common::{
            BudgetedArcCell, replayable_budgeted_arc_cell_on_dedicated_pool,
        };
        use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cell = BudgetedArcCell::new_replayable(
            analyzer.inner.analyzer_store().retention_budget(),
            "19398.failure",
            |_| 0,
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let failure = QueryReadIncomplete::ProofStopped {
            stop: ProofStop::Provider(ProviderProofStop::AnalyzerUnavailable),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        let result = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
            analyzer.record_query_incomplete(failure.clone());
            1
        });
        assert_eq!(*result.value(), 1);
        assert!(scope.captured_read_incompleteness().contains(&failure));
        assert!(cell.get().is_none());
        drop(scope);
        assert_eq!(
            *replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || 2).value(),
            2
        );
        let tiny = RetentionBudget::new(0);
        let cell = BudgetedArcCell::new_replayable(&tiny, "19398.pressure", |_| 0);
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let observe = || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let answer = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
                builds.fetch_add(1, Ordering::Relaxed);
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "stable gap".into(),
                ));
                3
            });
            (*answer.value(), scope.captured_read_incompleteness())
        };
        let first = observe();
        assert_eq!(observe(), first);
        assert!(!first.1.is_empty());
        assert_eq!(builds.load(Ordering::Relaxed), 2);
    }
    #[test]
    fn edited_generation_rebuilds_hierarchy() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let file = fixture.file("A.cs");
        assert!(!analyzer.hierarchy_test_files().value().contains(&file));
        std::fs::write(file.abs_path(), "class A { [Fact] public void Test() {} }").unwrap();
        let updated =
            IAnalyzer::update(&analyzer, &std::collections::BTreeSet::from([file.clone()]));
        assert!(updated.hierarchy_test_files().value().contains(&file));
        assert_eq!(
            updated
                .memo_caches
                .hierarchy_test_build_count
                .load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn dedicated_wave_rejects_generation_move() {
        use brokk_bifrost_analysis::analyzer::common::{
            BudgetedArcCell, replayable_budgeted_arc_cell_on_dedicated_pool,
        };
        for incomplete in [false, true] {
            let fixture = InlineTestProject::with_language(Language::CSharp)
                .file("A.cs", "class A {}")
                .build();
            let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
            let cell = BudgetedArcCell::new_replayable(
                analyzer.inner.analyzer_store().retention_budget(),
                "19398.generation",
                |_| 0,
            );
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let result = replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || {
                analyzer.fenced_global_using_full(|| {
                if incomplete {
                    analyzer.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap("stable gap".into()));
                }
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    analyzer.inner.analyzer_store().as_ref(),
                )
                .ensure_language_epoch_value("csharp", "19398-generation-move")
                .unwrap();
                1
            })
            });
            assert_eq!(*result.value(), 1);
            assert!(scope.captured_read_incompleteness().iter().any(|reason| matches!(reason, brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(error) if error.is_stale_generation())));
            assert!(cell.get().is_none());
            drop(scope);
            assert_eq!(
                *replayable_budgeted_arc_cell_on_dedicated_pool(&analyzer, &cell, || 2).value(),
                2
            );
        }
    }
}
