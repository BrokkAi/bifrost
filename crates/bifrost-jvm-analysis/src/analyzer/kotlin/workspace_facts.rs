//! Complete, position-independent Kotlin star-import inventory certificates.
use super::KotlinAnalyzer;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::semantic::{LengthDelimitedDigest, StableDigest};
use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};
use brokk_bifrost_analysis::analyzer::{FactSubject, IAnalyzer, WorkspaceFactFamily};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language};
use brokk_bifrost_core::hash::HashMap;
use std::sync::Arc;

pub(crate) struct TopLevelInventory {
    pub(crate) by_package: HashMap<String, Arc<Vec<CodeUnit>>>,
    digest: StableDigest,
    complete: bool,
}

pub(super) fn retained_top_level_inventory_bytes(inventory: &TopLevelInventory) -> usize {
    inventory.by_package.capacity().saturating_mul(2).saturating_mul(std::mem::size_of::<(String, Arc<Vec<CodeUnit>>)>() + 1)
        .saturating_add(inventory.by_package.iter().map(|(name, units)| {
            name.capacity().saturating_add(2 * std::mem::size_of::<usize>())
                .saturating_add(units.capacity().saturating_mul(std::mem::size_of::<CodeUnit>()))
                .saturating_add(units.iter().map(|unit| usize::try_from(brokk_bifrost_analysis::analyzer::cache_weight::estimate_code_unit(unit)).unwrap_or(usize::MAX)).fold(0usize, usize::saturating_add))
        }).fold(0usize, usize::saturating_add))
}

fn build_top_level_inventory(kotlin: &KotlinAnalyzer) -> TopLevelInventory {
    use brokk_bifrost_analysis::path_utils::workspace_relative_slash_path;
    use brokk_bifrost_jvm::kotlin::imports::build_kotlin_top_level_declarations_by_package;

    let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(kotlin);
    let by_package = build_kotlin_top_level_declarations_by_package(kotlin);
    let mut identities = by_package
        .iter()
        .flat_map(|(package, units)| {
            units.iter().map(move |unit| {
                (
                    package.as_str(),
                    workspace_relative_slash_path(unit.source().rel_path()),
                    unit.fq_name(),
                    unit.kind(),
                )
            })
        })
        .collect::<Vec<_>>();
    identities.sort();
    let mut hash = LengthDelimitedDigest::new(b"kotlin-top-level-inventory/v1");
    hash.push(&[u8::from(kotlin.has_complete_symbol_lookup_index())]);
    for (package, path, name, kind) in identities {
        hash.push(package.as_bytes());
        hash.push(path.as_bytes());
        hash.push(name.as_bytes());
        hash.push(format!("{kind:?}").as_bytes());
    }
    // Retain only the existing declaration inventory and a scalar certificate.
    // Failed builds return only their current answer; the shared cell stays empty.
    TopLevelInventory {
        by_package,
        digest: hash.finish(),
        complete: scope.read_completion().is_ok(),
    }
}

impl KotlinAnalyzer {
    pub(crate) fn top_level_inventory(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<TopLevelInventory>> {
        self.top_level_declarations_by_package.read(
            &memo_attribution(self),
            |cell| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                    self,
                    cell,
                    || build_top_level_inventory(self),
                )
            },
            |value| {
                if !value.complete {
                    self.record_unattributed_read();
                }
                AuthorityInputs::Fact {
                    language: Language::Kotlin,
                    subject: FactSubject::Whole,
                    answer: value.digest,
                }
            },
        )
    }
}

pub(super) fn answer(
    analyzer: &dyn IAnalyzer,
    family: WorkspaceFactFamily,
    language: Language,
    subject: &FactSubject,
) -> Option<StableDigest> {
    if language != Language::Kotlin
        || family != WorkspaceFactFamily::KotlinTopLevelDeclarations
        || !matches!(subject, FactSubject::Whole)
    {
        return None;
    }
    let inventory = resolve_analyzer::<KotlinAnalyzer>(analyzer)?.top_level_inventory();
    inventory.complete.then_some(inventory.digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, ReadKey, capture_query_reads};
    use brokk_bifrost_core::analyzer::capabilities::{
        ImportAnalysisProvider, TypeHierarchyProvider,
    };

    fn fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Kotlin)
            .file(
                "app/Use.kt",
                "package app\nimport lib.Base\nclass Use : Base()",
            )
            .file("lib/Base.kt", "package lib\nopen class Base")
            .file("elsewhere/Extra.kt", "package elsewhere\nclass Extra")
            .build()
    }

    fn captured_inventory(kotlin: &KotlinAnalyzer) -> StableDigest {
        let (digest, reads) = capture_query_reads(kotlin, || kotlin.top_level_inventory().digest);
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        assert_eq!(reads.keys().len(), 1, "{reads:?}");
        assert!(
            matches!(&reads.keys()[0], ReadKey::Lookup { .. }),
            "{reads:?}"
        );
        digest
    }

    #[test]
    fn top_level_inventory_rejects_an_unimported_declaration_edit() {
        use brokk_bifrost_analysis::analyzer::{
            ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        };
        let project = fixture();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let (_, reads) = capture_query_reads(base.analyzer(), || {
            assert!(
                answer(
                    base.analyzer(),
                    WorkspaceFactFamily::KotlinTopLevelDeclarations,
                    Language::Kotlin,
                    &FactSubject::Whole
                )
                .is_some()
            );
        });
        let verify = |head: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                head,
                &ChangedFacts::between(&base, head),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &reads.keys(),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        assert_eq!(verify(&base), ReadVerdict::Unchanged);
        // This file is not imported by Use.kt; its package still contributes
        // to the complete authority, including negative star-import answers.
        project
            .file("elsewhere/Extra.kt")
            .write("package elsewhere\nclass Replacement")
            .unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(verify(&head), ReadVerdict::Unchanged);
    }

    #[test]
    fn top_level_inventory_digest_repeats_on_a_warm_generation() {
        let project = fixture();
        let kotlin = KotlinAnalyzer::new(project.project_arc());
        assert_eq!(captured_inventory(&kotlin), captured_inventory(&kotlin));
    }

    #[test]
    fn top_level_inventory_ignores_comments_above_the_first_declaration() {
        let project = fixture();
        let before = captured_inventory(&KotlinAnalyzer::new(project.project_arc()));
        project
            .file("lib/Base.kt")
            .write("// comment\npackage lib\nopen class Base")
            .unwrap();
        assert_eq!(
            before,
            captured_inventory(&KotlinAnalyzer::new(project.project_arc()))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7496: warm JVM authority hits omitted their inputs from policy read sets"
    )]
    fn warm_kotlin_reference_dependency_and_descendant_indexes_name_the_source_realm() {
        let project = fixture();
        let kotlin = KotlinAnalyzer::new(project.project_arc());
        brokk_bifrost_analysis::test_support::ensure_analyzer_resolution(&kotlin);
        let file = project.file("lib/Base.kt");
        let owner = kotlin
            .all_declarations()
            .find(|unit| unit.fq_name() == "lib.Base")
            .unwrap();
        let files = kotlin.inner.all_files().to_vec();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        kotlin.prefetch_file_dependency_targets(&files, None, &cancellation);
        let read = || {
            assert!(!kotlin.referencing_files_of(&file).is_empty());
            kotlin.same_package_reference_index();
            assert!(kotlin.imported_files_from_infos(&file, &[]).is_some());
            assert!(
                !kotlin
                    .get_direct_descendants(&owner)
                    .definite()
                    .to_vec()
                    .is_empty()
            );
        };
        read();
        let references = || {
            kotlin.referencing_files_of(&file);
        };
        let reverse = || {
            kotlin.reverse_import_index();
        };
        let same_package = || {
            kotlin.same_package_reference_index();
        };
        let dependencies = || {
            kotlin.imported_files_from_infos(&file, &[]);
        };
        let descendants = || {
            assert!(kotlin.get_direct_descendants(&owner).is_complete());
        };
        let readers: [&dyn Fn(); 5] = [
            &references,
            &reverse,
            &same_package,
            &dependencies,
            &descendants,
        ];
        for reader in readers.into_iter().cycle().take(10) {
            let (_, reads) = capture_query_reads(&kotlin, reader);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert!(
                reads
                    .keys()
                    .iter()
                    .any(|key| matches!(key, ReadKey::Scope { .. })),
                "{reads:?}"
            );
        }
        kotlin.referencing_files.invalidate_all();
        let (_, reads) = capture_query_reads(&kotlin, read);
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        assert!(
            reads
                .keys()
                .iter()
                .any(|key| matches!(key, ReadKey::Scope { .. })),
            "{reads:?}"
        );
    }
}

#[cfg(test)]
mod dead_code_tests {
    use super::*;
    use crate::analyzer::kotlin::{DeadCodeBulkProof, KotlinDeadCodeBulk};
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7496: warm JVM authority hits omitted their inputs from policy read sets"
    )]
    fn warm_dead_code_edges_name_the_source_realm() {
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", "fun leaf() {}\nfun caller() { leaf() }")
            .build();
        let kotlin = KotlinAnalyzer::new(project.project_arc());
        let candidates = kotlin.all_declarations().collect::<Vec<_>>();
        let read = || assert!(KotlinDeadCodeBulk.build(&kotlin, &candidates).is_some());
        read();
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&kotlin, read);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert!(
                reads
                    .keys()
                    .iter()
                    .any(|key| matches!(key, ReadKey::Scope { .. })),
                "{reads:?}"
            );
        }
    }
}

#[cfg(test)]
mod external_receipt_budget_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: evicted JVM external receipts certified live indexes using new inputs"
    )]
    fn live_external_indexes_refuse_after_receipt_eviction() {
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", "class App {}")
            .file("pom.xml", "<project/>")
            .build();
        let analyzer = KotlinAnalyzer::new(project.project_arc());
        crate::analyzer::jvm::authority::assert_receipt_loss_refuses_live_index(
            &analyzer,
            &analyzer.external_index,
            || {
                analyzer
                    .external_declaration_index()
                    .expect("external provider available");
            },
        );
        let tiny = KotlinAnalyzer::new_with_config(
            project.project_arc(),
            brokk_bifrost_analysis::analyzer::AnalyzerConfig {
                retention_budget_bytes: Some(4 * 8),
                ..Default::default()
            },
        );
        let _ = tiny.external_declaration_index();
        assert!(!tiny.external_index.is_built());
    }
}
