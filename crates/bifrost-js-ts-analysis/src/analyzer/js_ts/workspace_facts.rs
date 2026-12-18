//! Position-free answers for the complete JS/TS workspace authorities.
use super::providers::{JsTsMemoSource, resolve_js_ts_source, resolved_import_target_files};
use brokk_bifrost_analysis::analyzer::common::{
    ReplayableQueryCache, ReplayableQueryCacheValue, build_replayable_query_cache,
    read_covered_descendant_cache, read_replayable_query_cache,
};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use brokk_bifrost_analysis::analyzer::{
    AuthorityInputs, FactSubject, IAnalyzer, LookupKind, LookupQuestion, ReadKey,
    WorkspaceAuthorityMemo, WorkspaceFactFamily,
};
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::capabilities::{
    DescendantIndexScope, DescendantIndexVariant, DirectDescendantIndex, ReverseFileIndex,
    build_reverse_file_index,
};
use brokk_bifrost_core::analyzer::pool_memo::pool_safe_parallel;
use brokk_bifrost_core::analyzer::query_token::{QueryScope, QueryToken};
use brokk_bifrost_core::analyzer::{CodeUnit, Language};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_js_ts::hierarchy::build_direct_descendant_index_by_unit;
use std::sync::Arc;

pub(crate) const FOLDED_MODULE_PATH_OWNER: &str = "$folded-path";

pub(crate) struct Descendants {
    pub index: DirectDescendantIndex,
    answer: StableDigest,
}

pub(crate) struct DescendantMemos {
    whole: WorkspaceAuthorityMemo<ReplayableQueryCache<(), Option<Arc<Descendants>>>>,
    production: WorkspaceAuthorityMemo<ReplayableQueryCache<(), Option<Arc<Descendants>>>>,
}
impl DescendantMemos {
    pub fn new(budget: &brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self {
            whole: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::JsTsDescendants,
                build_replayable_query_cache(
                    budget,
                    "jsts.direct_descendants.whole",
                    |value: &Option<Arc<Descendants>>| {
                        value.as_ref().map_or(0, |value| {
                            std::mem::size_of::<Descendants>()
                                + value.index.estimated_retained_bytes()
                        })
                    },
                ),
            ),
            production: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::JsTsProductionDescendants,
                build_replayable_query_cache(
                    budget,
                    "jsts.direct_descendants.production",
                    |value: &Option<Arc<Descendants>>| {
                        value.as_ref().map_or(0, |value| {
                            std::mem::size_of::<Descendants>()
                                + value.index.estimated_retained_bytes()
                        })
                    },
                ),
            ),
        }
    }
}

pub(crate) struct ReverseImports {
    pub index: ReverseFileIndex,
    answer: StableDigest,
}

pub(crate) fn reverse_import_memo(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> ReplayableQueryCache<(), Arc<ReverseImports>> {
    build_replayable_query_cache(
        budget,
        "jsts.reverse_imports",
        |value: &Arc<ReverseImports>| {
            let file_bytes = |file: &brokk_bifrost_core::analyzer::ProjectFile| {
                std::mem::size_of_val(file)
                    + file.root().as_os_str().len()
                    + file.rel_path().as_os_str().len()
            };
            std::mem::size_of::<ReverseImports>()
                + value.index.capacity()
                    * (std::mem::size_of::<brokk_bifrost_core::analyzer::ProjectFile>()
                        + std::mem::size_of::<
                            Arc<
                                brokk_bifrost_core::hash::HashSet<
                                    brokk_bifrost_core::analyzer::ProjectFile,
                                >,
                            >,
                        >()
                        + 1)
                + value
                    .index
                    .iter()
                    .map(|(file, sources)| {
                        file_bytes(file)
                            + sources.capacity()
                                * (std::mem::size_of::<brokk_bifrost_core::analyzer::ProjectFile>()
                                    + 1)
                            + sources.iter().map(file_bytes).sum::<usize>()
                    })
                    .sum::<usize>()
        },
    )
}

pub(super) fn unit_identity(unit: &CodeUnit) -> StableDigest {
    StableDigest::sha256(unit.declaration_id().as_str())
}

#[allow(clippy::type_complexity)]
pub(super) fn descendants(
    host: &dyn JsTsMemoSource,
    scope: &DescendantIndexScope<'_>,
) -> Option<
    Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            ReplayableQueryCacheValue<Option<Arc<Descendants>>>,
        >,
    >,
> {
    let (family, fact_family) = match scope.variant() {
        DescendantIndexVariant::WholeWorkspace => (
            &host.memo_caches().direct_descendant_index.whole,
            WorkspaceFactFamily::JsTsDescendants,
        ),
        DescendantIndexVariant::ProductionOnly => (
            &host.memo_caches().direct_descendant_index.production,
            WorkspaceFactFamily::JsTsProductionDescendants,
        ),
    };
    let build = || {
        (|| {
            let index = build_direct_descendant_index_by_unit(host, host, scope)?;
            // Enumerate the complete row domain, including imported ancestors.
            // The temporary vectors die with this one build; only the digest stays.
            let mut classes = Vec::new();
            for class in host.all_declarations().filter(|class| class.is_class()) {
                if match scope.admits(&class) {
                    Ok(value) => value,
                    Err(reason) => {
                        let _unavailable = reason;
                        return None;
                    }
                } {
                    classes.push(class);
                }
            }
            let mut ancestors = Vec::new();
            for class in &classes {
                let answer = super::providers::get_direct_ancestors(host, class);
                if answer.stopped_short() {
                    return None;
                }
                ancestors.extend_from_slice(answer.definite());
            }
            classes.extend(ancestors);
            classes.sort();
            classes.dedup();
            let mut rows = classes
                .iter()
                .map(|class| {
                    let mut children = index
                        .descendants(class)
                        .iter()
                        .map(unit_identity)
                        .collect::<Vec<_>>();
                    children.sort();
                    (unit_identity(class), children)
                })
                .collect::<Vec<_>>();
            rows.sort();
            let mut hash = CanonicalHasher::new(b"js-ts-descendants-v1");
            for (class, children) in rows {
                hash.value(class.as_bytes());
                hash.sequence("descendants", &children, |hash, child| {
                    hash.value(child.as_bytes())
                });
            }
            // The open set is part of every row's answer: a change to it must
            // change the digest even when no definite row moves. An empty set
            // adds nothing, so a workspace without one keeps its digest.
            let open_candidates = index
                .open_candidates()
                .iter()
                .map(unit_identity)
                .collect::<Vec<_>>();
            if !open_candidates.is_empty() {
                hash.sequence("open_candidates", &open_candidates, |hash, candidate| {
                    hash.value(candidate.as_bytes())
                });
            }
            Some(Descendants {
                index,
                answer: StableDigest::from_array(hash.finish()),
            })
        })()
    };
    family.read(
        &memo_attribution(host.analyzer()),
        |memo| {
            if memo.get(&()).is_none() && !(scope.keep_going())() {
                return None;
            }
            // The production variant is covered by its own whole-workspace
            // fact: the only production caller is the usage finder's
            // test-file exclusion (`scoped_usage_finder` -> `is_test_like_file`,
            // `is_test_like_path || file_is_test_only`), which is the exact
            // predicate `answer` re-evaluates for this family, so the fact's
            // digest is taken over every input the filtered index depends on.
            // The covering read is the one `record_workspace_authority_read`
            // records for the same fact, so a hit and a cold fill name the
            // same key.
            let entry = read_covered_descendant_cache(
                host.analyzer(),
                scope,
                memo,
                &(),
                || build().map(Arc::new),
                Some(|value: &Arc<Descendants>| {
                    Some(ReadKey::lookup(
                        LookupKind::WorkspaceFact,
                        LookupQuestion::WorkspaceFact {
                            family: fact_family,
                            language: host.language(),
                            subject: FactSubject::Whole,
                        },
                        value.answer,
                    ))
                }),
            );
            // A cold fill already recorded its reads live inside this
            // capture; only a hit replays, from the helper above.
            entry.value().as_ref()?;
            Some(entry)
        },
        |value| match value {
            Some(value) => AuthorityInputs::Fact {
                language: host.language(),
                subject: FactSubject::Whole,
                answer: value.replay().as_ref().expect("present descendants").answer,
            },
            None => AuthorityInputs::Unnamed,
        },
    )
}

fn reverse_value(index: ReverseFileIndex) -> ReverseImports {
    let mut rows = index
        .iter()
        .map(|(target, sources)| {
            let mut sources = sources.iter().map(rel_path_string).collect::<Vec<_>>();
            sources.sort();
            (rel_path_string(target), sources)
        })
        .collect::<Vec<_>>();
    rows.sort();
    let mut hash = CanonicalHasher::new(b"js-ts-reverse-imports-v1");
    for (target, sources) in rows {
        hash.value(target.as_bytes());
        hash.sequence("importers", &sources, |hash, source| {
            hash.value(source.as_bytes())
        });
    }
    ReverseImports {
        index,
        answer: StableDigest::from_array(hash.finish()),
    }
}

pub(super) fn reverse_imports(
    host: &dyn JsTsMemoSource,
    token: QueryToken<'_>,
) -> Arc<
    brokk_bifrost_core::retention_budget::Accounted<ReplayableQueryCacheValue<Arc<ReverseImports>>>,
> {
    host.memo_caches().reverse_import_index.read(
        &memo_attribution(host.analyzer()),
        |memo| {
            read_replayable_query_cache(memo, &(), || {
                complete_reverse_import_build(host.analyzer(), || {
                    reverse_value(build_reverse_file_index(
                        &host.all_files(),
                        |file| resolved_import_target_files(host, token, file),
                        pool_safe_parallel(),
                    ))
                })
            })
        },
        |value| AuthorityInputs::Fact {
            language: host.language(),
            subject: FactSubject::Whole,
            answer: value.replay().answer,
        },
    )
}

fn complete_reverse_import_build<T>(
    analyzer: &dyn IAnalyzer,
    build: impl FnOnce() -> T,
) -> Result<ReplayableQueryCacheValue<Arc<T>>, ReplayableQueryCacheValue<Arc<T>>> {
    brokk_bifrost_analysis::analyzer::common::replayable_query_cache_value(analyzer, || {
        Arc::new(build())
    })
}

fn module_paths_answer(host: &dyn JsTsMemoSource, subject: &FactSubject) -> Option<StableDigest> {
    let root = host.project().root().to_path_buf();
    let answer = match subject {
        FactSubject::FileNamedMember {
            rel_path,
            owner,
            member,
            environment: None,
        } if owner.as_ref() == FOLDED_MODULE_PATH_OWNER && member.is_empty() => {
            let norm = brokk_bifrost_core::analyzer_owned_paths::normalize_relative(
                std::path::Path::new(rel_path.as_ref()),
            )?;
            let membership = host.analyzer().generation_membership();
            let super::cache::FoldedModulePathDecision::Folded(kind) =
                super::cache::decide_folded_module_path(
                    membership.as_ref(),
                    host.project(),
                    host.memo_caches(),
                    &norm,
                )
            else {
                return None;
            };
            return brokk_bifrost_core::analyzer::project_reads::observed_path_kind_digest(kind)
                .map(StableDigest::from_array);
        }
        FactSubject::FileNamedMember {
            rel_path,
            owner,
            member,
            environment: None,
        } if owner.is_empty() => {
            let file = brokk_bifrost_core::analyzer::ProjectFile::new(root, rel_path.as_ref());
            host.alias_resolver()
                .candidate_bases_fact_answer(&file, member)?
        }
        FactSubject::File { rel_path } => {
            let file = brokk_bifrost_core::analyzer::ProjectFile::new(root, rel_path.as_ref());
            host.alias_resolver().library_selection_fact_answer(&file)?
        }
        _ => return None,
    };
    Some(StableDigest::from_array(answer))
}

pub(super) fn answer(
    analyzer: &dyn IAnalyzer,
    family: WorkspaceFactFamily,
    language: Language,
    subject: &FactSubject,
) -> Option<StableDigest> {
    if family == WorkspaceFactFamily::JsTsMemberSurface {
        return super::type_flow::member_surface_fact_answer(analyzer, language, subject);
    }
    if family == WorkspaceFactFamily::JsTsModulePaths {
        let host = resolve_js_ts_source(analyzer, language)?;
        return module_paths_answer(host, subject);
    }
    if !matches!(subject, FactSubject::Whole) {
        return None;
    }
    let host = resolve_js_ts_source(analyzer, language)?;
    let cancellation = CancellationToken::default();
    match family {
        WorkspaceFactFamily::JsTsWorkspacePackages => Some(StableDigest::from_array(
            host.alias_resolver().workspace_package_answer()?,
        )),
        WorkspaceFactFamily::JsTsReverseImports => {
            let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
            Some(reverse_imports(host, scope.token()).replay().answer)
        }
        WorkspaceFactFamily::JsTsDescendants => {
            descendants(host, &DescendantIndexScope::whole_workspace(&cancellation))
                .map(|value| value.replay().as_ref().expect("present descendants").answer)
        }
        WorkspaceFactFamily::JsTsProductionDescendants => {
            let excluded = |file: &brokk_bifrost_core::analyzer::ProjectFile| {
                if brokk_bifrost_core::analyzer::test_paths::is_test_like_path(
                    &rel_path_string(file),
                    language,
                ) {
                    return Ok(true);
                }
                analyzer.file_is_test_only(file).map_err(|reason| {
                    analyzer.record_query_incomplete(reason);
                    brokk_bifrost_core::analyzer::capabilities::SourceExclusionUnavailable
                })
            };
            descendants(
                host,
                &DescendantIndexScope::excluding_sources(&cancellation, &excluded),
            )
            .map(|value| value.replay().as_ref().expect("present descendants").answer)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::type_flow::{ClassIdentity, MemberAccessKind};
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, AnalyzerQueryScope, ChangedFacts, LookupKind, LookupMemo, LookupQuestion,
        LookupReplayLimits, NoSummaryAnswers, QueryReadIncomplete, ReadKey, ReadVerdict,
        capture_query_reads,
    };
    use brokk_bifrost_analysis::inline_project::{BuiltInlineTestProject, InlineTestProject};
    #[cfg(test)]
    use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#21621: config literal paths retain authority over ignored files without admitting wildcard imports"
    )]
    fn literal_and_listing_routes_to_same_ignored_file_diverge() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(".gitignore", "generated/\n")
            .file("generated/x.ts", "export const hidden = 1;\n")
            .file("src/fallback.ts", "export const fallback = 1;\n")
            .file("bad/tsconfig.json", "{}")
            .file("tsconfig.json", r#"{"compilerOptions":{"paths":{"@gen":["generated/x.ts","src/fallback.ts"],"@/*":["generated/*"]}}}"#)
            .file("package.json", r#"{"name":"testpkg","exports":{"./gen":"./generated/x.ts"}}"#)
            .file("app.ts", "export const app = 1;\n")
            .build();
        let languages = std::collections::BTreeSet::from([Language::TypeScript]);
        let mut workspace = WorkspaceAnalyzer::build_persisted_for_languages(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
            &languages,
        )
        .unwrap();
        let answers = |workspace: &WorkspaceAnalyzer| {
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            ["@gen", "testpkg/gen", "./generated/x", "@/x"].map(|specifier| {
                resolve_js_ts_binder_module(
                    host.project(),
                    &project.file("app.ts"),
                    specifier,
                    Language::TypeScript,
                    Some(host.alias_resolver()),
                )
            })
        };
        let verify = |answers: &[JsTsModuleResolution; 4], present: bool| {
            if present {
                for answer in &answers[..2] {
                    assert!(
                        matches!(answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == std::path::Path::new("generated/x.ts")),
                        "{answer:?}"
                    );
                }
            } else {
                assert!(
                    matches!(&answers[0], JsTsModuleResolution::Resolved(files) if files.contains(&project.file("src/fallback.ts"))),
                    "{:?}",
                    answers[0]
                );
                assert!(
                    matches!(
                        answers[1],
                        JsTsModuleResolution::Unresolved | JsTsModuleResolution::External
                    ),
                    "{:?}",
                    answers[1]
                );
            }
            for answer in &answers[2..] {
                assert!(
                    matches!(
                        answer,
                        JsTsModuleResolution::Unresolved | JsTsModuleResolution::External
                    ),
                    "{answer:?}"
                );
            }
        };
        verify(&answers(&workspace), true);
        let changed = std::collections::BTreeSet::from([project.file("generated/x.ts")]);
        for present in [false, true] {
            if present {
                std::fs::write(
                    project.root().join("generated/x.ts"),
                    "export const hidden = 1;",
                )
                .unwrap();
            } else {
                std::fs::remove_file(project.root().join("generated/x.ts")).unwrap();
            }
            workspace = workspace.update(&changed);
            let warm = answers(&workspace);
            verify(&warm, present);
            let reopened = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(warm, answers(&reopened));
            assert_eq!(warm, answers(&fresh));
        }
    }

    #[test]
    #[hardwon("#21621: alias candidate receipts distinguish literal and substituted authority")]
    fn alias_candidate_receipt_captures_origin() {
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("app.ts", "export const app = 1;\n")
            .file(
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@gen/*":["generated/*"]}}}"#,
            )
            .build();
        let first = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let first_host = resolve_js_ts_source(first.analyzer(), Language::TypeScript).unwrap();
        let first_answer = first_host
            .alias_resolver()
            .candidate_bases_fact_answer(&project.file("app.ts"), "@gen/x")
            .unwrap();
        std::fs::write(
            project.root().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@gen/x":["generated/x"]}}}"#,
        )
        .unwrap();
        let second = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let second_host = resolve_js_ts_source(second.analyzer(), Language::TypeScript).unwrap();
        assert_ne!(
            first_answer,
            second_host
                .alias_resolver()
                .candidate_bases_fact_answer(&project.file("app.ts"), "@gen/x")
                .unwrap()
        );
    }

    #[test]
    #[hardwon("#21621: root index and listed assets remain visible to folded module paths")]
    fn folded_paths_resolve_root_index_and_listed_assets_across_reopen() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("index.ts", "export const root = 1;\n")
            .file("app.ts", "import './';\n")
            .file("src/app.ts", "import '../';\n")
            .build();
        let languages = std::collections::BTreeSet::from([Language::TypeScript]);
        let mut workspace = WorkspaceAnalyzer::build_persisted_for_languages(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
            &languages,
        )
        .unwrap();
        let check = |workspace: &WorkspaceAnalyzer, present: bool, phase: &str| {
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            for (source, specifier, target) in [
                ("app.ts", "./", "index.ts"),
                ("src/app.ts", "../", "index.ts"),
                ("app.ts", "./message.txt", "message.txt"),
                ("app.ts", "./notes.md", "notes.md"),
            ] {
                let got = resolve_js_ts_binder_module(
                    host.project(),
                    &project.file(source),
                    specifier,
                    Language::TypeScript,
                    Some(host.alias_resolver()),
                );
                assert_eq!(
                    matches!(&got, JsTsModuleResolution::Resolved(files) if files.contains(&project.file(target))),
                    target == "index.ts" || present,
                    "{phase}: {source}: {specifier}: {got:?}"
                );
            }
        };
        check(&workspace, false, "initial");
        let changed = std::collections::BTreeSet::from([
            project.file("message.txt"),
            project.file("notes.md"),
        ]);
        for present in [true, false] {
            for name in ["message.txt", "notes.md"] {
                if present {
                    std::fs::write(project.root().join(name), "asset").unwrap();
                } else {
                    std::fs::remove_file(project.root().join(name)).unwrap();
                }
            }
            check(
                &project.certified_workspace_analyzer(AnalyzerConfig::default()),
                present,
                "fresh",
            );
            workspace = workspace.update(&changed);
            check(&workspace, present, "warm");
            let reopened = WorkspaceAnalyzer::build_persisted_for_languages(
                project.certified_project_dyn(),
                AnalyzerConfig::default(),
                &languages,
            )
            .unwrap();
            check(&reopened, present, "reopened");
            check(
                &project.certified_workspace_analyzer(AnalyzerConfig::default()),
                present,
                "fresh",
            );
        }
    }

    #[test]
    #[hardwon("#21621: unavailable fold cannot admit an ignored wildcard shadow")]
    fn unavailable_fold_uses_listing_for_wildcard_resolution() {
        use brokk_bifrost_js_ts::imports::resolve_js_ts_module_specifier;
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(".gitignore", "generated/\n")
            .file("bad/tsconfig.json", "{}")
            .file(
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["generated/*","src/*"]}}}"#,
            )
            .file("src/x.ts", "export const target = 1;\n")
            .file("app.ts", "import '@/x';\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        std::fs::write(project.root().join("bad/tsconfig.json"), [0xff, 0]).unwrap();
        std::fs::create_dir(project.root().join("generated")).unwrap();
        std::fs::write(
            project.root().join("generated/x.ts"),
            "export const shadow = 1;",
        )
        .unwrap();
        let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
        assert!(
            host.memo_caches()
                .resolution_inputs_digest(workspace.analyzer(), host.project())
                .is_none()
        );
        let result = resolve_js_ts_module_specifier(
            host.project(),
            &project.file("app.ts"),
            "@/x",
            Language::TypeScript,
            Some(host.alias_resolver()),
        );
        assert_eq!(result, vec![project.file("src/x.ts")]);
    }

    #[test]
    #[hardwon("#19331: retained JS/TS resolver was rebuilt from the old membership")]
    fn retained_typescript_resolver_uses_new_membership_on_direct_update() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{
            LanguageAnalyzer, MultiAnalyzer, resolve_analyzer,
        };
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, WorkspaceFileListingCache,
        };
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            QueryReadIncomplete, SemanticEvidenceGapKind,
        };
        use brokk_bifrost_js_ts::imports::resolve_js_ts_module_binding_candidates;
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(
            root.join("app.ts"),
            "import { value } from './new.js'; value();",
        )
        .unwrap();
        std::fs::write(root.join("existing.js"), "export const existing = 1;").unwrap();
        // Ignore input ctimes must age past the filesystem's two-second race window.
        std::thread::sleep(std::time::Duration::from_millis(2050));
        // Model a certified ignore receipt independent of listing identity: the
        // fixture changes only source membership, never its ignore inputs.
        struct StableIgnoreProject(FilesystemProject);
        impl Project for StableIgnoreProject {
            fn root(&self) -> &std::path::Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(
                &self,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(
                &self,
                path: &std::path::Path,
            ) -> Option<brokk_bifrost_analysis::analyzer::ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn all_files_with_ignore_observation(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing>
            {
                self.0.all_files_with_ignore_observation()
            }
            fn listing_ignore_inputs_verified(
                &self,
                _: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
            ) -> bool {
                true
            }
        }
        let project = Arc::new(StableIgnoreProject(
            FilesystemProject::with_cached_listing(
                &root,
                Arc::new(WorkspaceFileListingCache::new(root.clone())),
            )
            .unwrap(),
        ));
        let base =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap()
                .update(&std::collections::BTreeSet::new());
        let before = resolve_analyzer::<crate::TypescriptAnalyzer>(base.analyzer()).unwrap();
        assert!(before.ignore_inputs_verified());
        let generation = before.inner().language_generation("typescript:ts");
        assert!(generation.is_some());
        let target = brokk_bifrost_analysis::analyzer::ProjectFile::new(root.clone(), "new.js");
        target.write("export function value() {}").unwrap();
        assert!(project.0.update_cached_listing_for_path(target.rel_path()));
        let WorkspaceAnalyzer::Multi(multi) = &base else {
            panic!("expected multi analyzer")
        };
        let updates = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&updates);
        let head = MultiAnalyzer::with_ordered_delegate_updates_for_test(
            move |language| observed.lock().unwrap().push(language),
            || multi.update(&std::collections::BTreeSet::from([target])),
        );
        assert!(
            !updates.lock().unwrap().contains(&Language::TypeScript),
            "TypeScript must be retained"
        );
        let ts = resolve_analyzer::<crate::TypescriptAnalyzer>(&head).unwrap();
        assert_eq!(ts.inner().language_generation("typescript:ts"), generation);
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(root, "app.ts");
        let answer = |analyzer: &dyn IAnalyzer| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let host = resolve_js_ts_source(analyzer, Language::TypeScript).unwrap();
            let lookup = AnalyzerDefinitionLookup::new(analyzer, Language::TypeScript);
            let result = resolve_js_ts_module_binding_candidates(
                host,
                &lookup,
                Language::TypeScript,
                &file,
                "./new.js",
                "value",
                Some(host.alias_resolver()),
                true,
            )
            .into_result(&file, "./new.js");
            drop(scope);
            result.expect_err("foreign target must be reported as incomplete")
        };
        let cold =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let expected = answer(cold.analyzer());
        assert!(
            matches!(expected.base_cause(), QueryReadIncomplete::SemanticEvidenceGap(gap) if gap.kind == SemanticEvidenceGapKind::CrossLanguageImportTarget),
            "{expected:?}"
        );
        assert_eq!(answer(&head), expected);
    }

    #[test]
    #[hardwon("#19331: ignored listing additions left retained import targets stale")]
    fn ignored_add_on_empty_update_refreshes_retained_typescript_imports() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{
            LanguageAnalyzer, resolve_analyzer,
        };
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, WorkspaceFileListingCache,
        };
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(
            root.join("main.ts"),
            "import { value } from './peer.js'; value();",
        )
        .unwrap();
        std::fs::write(root.join(".bifrostignore"), "peer.js\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2050));
        struct StableIgnoreProject(FilesystemProject);
        impl Project for StableIgnoreProject {
            fn root(&self) -> &std::path::Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(
                &self,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<
                std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
            > {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(
                &self,
                path: &std::path::Path,
            ) -> Option<brokk_bifrost_analysis::analyzer::ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn all_files_with_ignore_observation(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing>
            {
                self.0.all_files_with_ignore_observation()
            }
            fn listing_ignore_inputs_verified(
                &self,
                _: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
            ) -> bool {
                true
            }
        }
        let project = Arc::new(StableIgnoreProject(
            FilesystemProject::with_cached_listing(
                &root,
                Arc::new(WorkspaceFileListingCache::new(root.clone())),
            )
            .unwrap(),
        ));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap()
                .update(&std::collections::BTreeSet::new());
        let before = resolve_analyzer::<crate::TypescriptAnalyzer>(workspace.analyzer()).unwrap();
        assert!(before.ignore_inputs_verified());
        let generation = before.inner().language_generation("typescript:ts");
        assert!(generation.is_some());
        let importer = brokk_bifrost_analysis::analyzer::ProjectFile::new(root.clone(), "main.ts");
        let target = brokk_bifrost_analysis::analyzer::ProjectFile::new(root, "peer.js");
        let query = |workspace: &WorkspaceAnalyzer| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            let targets = super::super::providers::resolved_import_target_files(
                host,
                scope.token(),
                &importer,
            );
            let units =
                super::super::providers::imported_code_units_of(host, scope.token(), &importer);
            (targets, (**units).clone())
        };
        assert!(query(&workspace).0.is_empty());
        target.write("export function value() {};").unwrap();
        assert!(project.0.update_cached_listing_for_path(target.rel_path()));
        let next = workspace.update(&std::collections::BTreeSet::new());
        let after = resolve_analyzer::<crate::TypescriptAnalyzer>(next.analyzer()).unwrap();
        assert_eq!(
            after.inner().language_generation("typescript:ts"),
            generation
        );
        let cold =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let expected = query(&cold);
        assert!(
            expected.0.contains(&target),
            "cold must resolve the ignored target: {expected:?}"
        );
        assert_eq!(query(&next), expected);
    }

    #[test]
    fn ignored_filesystem_edit_replaces_retained_typescript_bundle() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{
            LanguageAnalyzer, resolve_analyzer,
        };
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, WorkspaceFileListingCache};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(root.join("main.ts"), "export const x = 1;").unwrap();
        std::fs::write(root.join(".gitignore"), "ignored.css\n").unwrap();
        std::fs::write(root.join("ignored.css"), "before").unwrap();
        // The receipt fences both mtime and ctime. set_times cannot backdate
        // ctime on Unix, so let the two-second racy window elapse.
        std::thread::sleep(std::time::Duration::from_millis(2050));
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = Arc::new(FilesystemProject::with_cached_listing(&root, cache).unwrap());
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap();
        let workspace = workspace.update(&std::collections::BTreeSet::new());
        let before = resolve_analyzer::<crate::TypescriptAnalyzer>(workspace.analyzer()).unwrap();
        assert!(
            before.ignore_inputs_verified(),
            "filesystem owner must certify its retained listing"
        );
        let generation = before.inner().language_generation("typescript:ts");
        let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
        let resolver = host.alias_resolver().clone();
        let bundle = host.memo_caches() as *const _;
        let ignored =
            brokk_bifrost_analysis::analyzer::ProjectFile::new(root.clone(), "ignored.css");
        ignored.write("after").unwrap();
        let next = workspace.update(&std::collections::BTreeSet::from([ignored]));
        let after = resolve_analyzer::<crate::TypescriptAnalyzer>(next.analyzer()).unwrap();
        assert_eq!(
            after.inner().language_generation("typescript:ts"),
            generation
        );
        let host = resolve_js_ts_source(next.analyzer(), Language::TypeScript).unwrap();
        assert!(!Arc::ptr_eq(&resolver, host.alias_resolver()));
        assert_ne!(bundle, host.memo_caches() as *const _);
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        let importer = brokk_bifrost_analysis::analyzer::ProjectFile::new(root.clone(), "main.ts");
        let query = |workspace: &WorkspaceAnalyzer| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            let value =
                super::super::providers::imported_code_units_of(host, scope.token(), &importer);
            ((**value).clone(), scope.captured_read_incompleteness())
        };
        let cold =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap();
        assert_eq!(query(&next), query(&cold));
        assert!(resolve_js_ts_source(next.analyzer(), Language::JavaScript).is_none());
        let old_resolver = host.alias_resolver().clone();
        let js = brokk_bifrost_analysis::analyzer::ProjectFile::new(root, "new.js");
        js.write("export const value = 1;").unwrap();
        use brokk_bifrost_core::analyzer::project::Project;
        assert!(project.update_cached_listing_for_path(js.rel_path()));
        let with_js = next.update(&std::collections::BTreeSet::from([js]));
        assert!(resolve_js_ts_source(with_js.analyzer(), Language::JavaScript).is_some());
        let ts = resolve_analyzer::<crate::TypescriptAnalyzer>(with_js.analyzer()).unwrap();
        assert_eq!(ts.inner().language_generation("typescript:ts"), generation);
        assert!(!Arc::ptr_eq(
            &old_resolver,
            resolve_js_ts_source(with_js.analyzer(), Language::TypeScript)
                .unwrap()
                .alias_resolver()
        ));
    }

    #[test]
    fn foreign_edits_replace_retained_typescript_memo_bundle() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{
            LanguageAnalyzer, resolve_analyzer,
        };
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use std::sync::Arc;
        let project = InlineTestProject::new()
            .file(
                "main.ts",
                "import Widget from './Widget.vue'; export { Widget };\n",
            )
            .file("other.js", "export const x = 1;\n")
            .file("Widget.vue", "<template>before</template>")
            .file("asset.css", "before")
            .file("tsconfig.json", "{}")
            .file("package.json", "{}")
            .build();
        let input: Arc<dyn brokk_bifrost_core::analyzer::project::Project> = Arc::new(
            brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
                project.root(),
                [
                    "main.ts",
                    "other.js",
                    "Widget.vue",
                    "asset.css",
                    "tsconfig.json",
                    "package.json",
                ]
                .into_iter()
                .map(std::path::PathBuf::from),
                vec![],
            ),
        );
        let dir = tempfile::tempdir().unwrap();
        let store =
            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                &dir.path().join("retained.sqlite"),
            )
            .unwrap();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
                input.as_ref(),
                Arc::new(store),
                false,
            );
        let mut workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            input.clone(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let importer = project.file("main.ts");
        for (path, contents) in [
            ("other.js", Some("export const x = 2;")),
            ("Widget.vue", Some("<template>after</template>")),
            ("Widget.vue", None),
            ("Widget.vue", Some("<template>restored</template>")),
            ("asset.css", Some("after")),
        ] {
            let before =
                resolve_analyzer::<crate::TypescriptAnalyzer>(workspace.analyzer()).unwrap();
            assert!(before.ignore_inputs_verified());
            let generation = before.inner().language_generation("typescript:ts");
            assert!(generation.is_some());
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            let resolver = host.alias_resolver().clone();
            let bundle = host.memo_caches() as *const _;
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            super::super::providers::imported_code_units_of(host, scope.token(), &importer);
            drop(scope);
            let changed = project.file(path);
            if let Some(contents) = contents {
                changed.write(contents).unwrap();
            } else {
                std::fs::remove_file(changed.abs_path()).unwrap();
            }
            let next = workspace.update(&std::collections::BTreeSet::from([changed]));
            let after = resolve_analyzer::<crate::TypescriptAnalyzer>(next.analyzer()).unwrap();
            assert_eq!(
                after.inner().language_generation("typescript:ts"),
                generation,
                "{path}"
            );
            let next_host = resolve_js_ts_source(next.analyzer(), Language::TypeScript).unwrap();
            assert!(
                !Arc::ptr_eq(&resolver, next_host.alias_resolver()),
                "{path}"
            );
            assert_ne!(bundle, next_host.memo_caches() as *const _, "{path}");
            let query = |workspace: &WorkspaceAnalyzer| {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
                let host =
                    resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
                let units =
                    super::super::providers::imported_code_units_of(host, scope.token(), &importer);
                ((**units).clone(), scope.captured_read_incompleteness())
            };
            let cold_dir = tempfile::tempdir().unwrap();
            let cold_store =
                brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                    &cold_dir.path().join("cold.sqlite"),
                )
                .unwrap();
            let cold_context =
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
                    input.as_ref(),
                    Arc::new(cold_store),
                    false,
                );
            let cold = WorkspaceAnalyzer::build_with_store_context_for_test(
                input.clone(),
                AnalyzerConfig::default(),
                cold_context,
            )
            .unwrap();
            assert_eq!(query(&next), query(&cold), "{path}");
            workspace = next;
        }
        let WorkspaceAnalyzer::Multi(multi) = &workspace else {
            panic!("expected multi analyzer")
        };
        let before = resolve_js_ts_source(multi.as_ref(), Language::TypeScript)
            .unwrap()
            .alias_resolver()
            .clone();
        let js = project.file("other.js");
        js.write("export const x = 3;").unwrap();
        let direct = brokk_bifrost_analysis::analyzer::IAnalyzer::update(
            multi.as_ref(),
            &std::collections::BTreeSet::from([js]),
        );
        let direct_ts = resolve_analyzer::<crate::TypescriptAnalyzer>(&direct).unwrap();
        let old_ts = resolve_analyzer::<crate::TypescriptAnalyzer>(workspace.analyzer()).unwrap();
        assert_eq!(
            direct_ts.inner().language_generation("typescript:ts"),
            old_ts.inner().language_generation("typescript:ts")
        );
        assert!(!Arc::ptr_eq(
            &before,
            resolve_js_ts_source(&direct, Language::TypeScript)
                .unwrap()
                .alias_resolver()
        ));
        for (path, contents) in [
            ("main.ts", "export const changed = 1;"),
            ("tsconfig.json", "{\"compilerOptions\":{\"strict\":true}}"),
            ("package.json", "{\"name\":\"changed\"}"),
        ] {
            let before = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript)
                .unwrap()
                .alias_resolver()
                .clone();
            let changed = project.file(path);
            changed.write(contents).unwrap();
            workspace = workspace.update(&std::collections::BTreeSet::from([changed]));
            assert!(
                !Arc::ptr_eq(
                    &before,
                    resolve_js_ts_source(workspace.analyzer(), Language::TypeScript)
                        .unwrap()
                        .alias_resolver()
                ),
                "{path}"
            );
        }
    }

    #[test]
    #[hardwon("#18846: oversized inventories must be retained while receipts fail closed")]
    fn oversized_inventories_are_reused_and_unattributed() {
        for case in 0..3 {
            let oversized_manifest = case == 0;
            let oversized = "x".repeat(1024 * 1024 + 1);
            let project = InlineTestProject::new()
                .file("app.js", "import 'library';\n")
                .file(
                    "package.json",
                    if oversized_manifest {
                        oversized.as_str()
                    } else {
                        "{}"
                    },
                )
                .file(
                    "types.d.ts",
                    if oversized_manifest {
                        "export {};"
                    } else {
                        oversized.as_str()
                    },
                )
                .build();
            if case == 2 {
                std::fs::write(project.file("types.d.ts").abs_path(), [0xff, 0]).unwrap();
            }
            let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
            let host = resolve_js_ts_source(workspace.analyzer(), Language::JavaScript).unwrap();
            let resolver = host.alias_resolver();
            let file = project.file("app.js");
            for _ in 0..2 {
                let (answer, reads) = capture_query_reads(workspace.analyzer(), || {
                    resolver.npm_module_ownership(&file, "library", Language::JavaScript, None)
                });
                assert_eq!(
                    answer,
                    brokk_bifrost_js_ts::tsconfig::NpmModuleOwnership::Unknown
                );
                assert!(reads.unattributed_reads() > 0, "{reads:?}");
                let (package_builds, ambient_builds) = resolver.inventory_build_counts_for_test();
                assert_eq!(package_builds, 1);
                assert_eq!(ambient_builds, usize::from(!oversized_manifest));
            }
        }
    }

    #[test]
    #[hardwon("#18846: unavailable memo evidence must not poison unrelated broad receipts")]
    fn unavailable_memo_is_fail_closed_and_operation_local() {
        let project = InlineTestProject::new()
            .file("bad/app.js", "import 'library';\n")
            .file("bad/tsconfig.json", "{}")
            .file("good/app.js", "import 'library';\n")
            .file(
                "good/tsconfig.json",
                r#"{"compilerOptions":{"paths":{"library":["./missing"]}}}"#,
            )
            .file("package.json", "{}")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(workspace.analyzer(), Language::JavaScript).unwrap();
        let resolver = host.alias_resolver();
        let bad = project.file("bad/app.js");
        let good = project.file("good/app.js");
        std::fs::write(project.file("bad/tsconfig.json").abs_path(), [0xff, 0]).unwrap();
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                resolver.npm_module_ownership(&bad, "library", Language::JavaScript, None)
            });
            assert!(reads.unattributed_reads() > 0, "{reads:?}");
        }
        let (_, reads) = capture_query_reads(workspace.analyzer(), || {
            resolver.npm_module_ownership(&good, "library", Language::JavaScript, None)
        });
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "good/tsconfig.json")), "{reads:?}");
    }

    #[test]
    #[hardwon("#18846: mixed JS/TS resolver receipts must verify on the same head")]
    fn issue_18846_ambient_receipt() {
        let project = InlineTestProject::new()
            .file("a.js", "import 'library';\n")
            .file("types.d.ts", "declare module 'library' {}\n")
            .file("package.json", "{}")
            .file("readme.txt", "before")
            .build();
        let input = project.certified_project_dyn();
        let dir = tempfile::tempdir().unwrap();
        let store =
            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                &dir.path().join("store.sqlite"),
            )
            .unwrap();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
                input.as_ref(),
                std::sync::Arc::new(store),
                false,
            );
        let base = WorkspaceAnalyzer::build_with_store_context_for_test(
            input,
            AnalyzerConfig::default(),
            context,
        )
        .unwrap()
        .update(&std::collections::BTreeSet::new());
        let file = project.file("a.js");
        let host = resolve_js_ts_source(base.analyzer(), Language::JavaScript).unwrap();
        let answer = |workspace: &WorkspaceAnalyzer| {
            let host = resolve_js_ts_source(workspace.analyzer(), Language::JavaScript).unwrap();
            capture_query_reads(workspace.analyzer(), || {
                host.alias_resolver().npm_module_ownership(
                    &file,
                    "library",
                    Language::JavaScript,
                    None,
                )
            })
        };
        // Capture the retained inventory, not just its construction reads.
        host.alias_resolver()
            .npm_module_ownership(&file, "library", Language::JavaScript, None);
        let (before, reads) = answer(&base);
        assert_eq!(
            before,
            brokk_bifrost_js_ts::tsconfig::NpmModuleOwnership::Unknown
        );
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &reads.keys()),
            ReadVerdict::Unchanged
        );
        let unrelated = project.file("readme.txt");
        unrelated.write("after").unwrap();
        let head = base.update(&std::collections::BTreeSet::from([unrelated]));
        assert_eq!(
            verify(&head, &ChangedFacts::between(&base, &head), &reads.keys()),
            ReadVerdict::Unchanged
        );
        assert_eq!(answer(&head).0, before);
        let ts = project.file("types.d.ts");
        use brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer;
        let delegate = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::javascript::JavascriptAnalyzer,
        >(head.analyzer())
        .unwrap();
        assert!(delegate.should_receive_changed_file(Language::JavaScript, &ts));
        ts.write("export {};\n").unwrap();
        let (stale_answer, stale_reads) = answer(&head);
        assert_eq!(stale_answer, before);
        let edited = head.update(&std::collections::BTreeSet::from([ts]));
        assert!(matches!(
            verify(
                &edited,
                &ChangedFacts::between(&base, &edited),
                &reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));
        assert!(matches!(
            verify(
                &edited,
                &ChangedFacts::between(&head, &edited),
                &stale_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));
        let (incremental, _) = answer(&edited);
        let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(incremental, answer(&fresh).0);
        assert_ne!(incremental, before);
        let manifest = project.file("package.json");
        manifest
            .write(r#"{"dependencies":{"library":"file:./local"}}"#)
            .unwrap();
        let (stale_package_answer, stale_package_reads) = answer(&edited);
        assert_eq!(stale_package_answer, incremental);
        let package_head = edited.update(&std::collections::BTreeSet::from([manifest.clone()]));
        assert!(matches!(
            verify(
                &package_head,
                &ChangedFacts::between(&edited, &package_head),
                &stale_package_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));
        assert_ne!(answer(&package_head).0, stale_package_answer);
        manifest.write("{}").unwrap();

        // Explicit production file sets have immutable membership and certify ignore inputs.
        // First prove an irrelevant TS edit really skips the uninitialized JS resolver.
        let explicit: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project> =
            std::sync::Arc::new(
                brokk_bifrost_core::analyzer::project::FileSetProject::from_listing(
                    project.root(),
                    ["a.js", "types.d.ts", "package.json", "readme.txt"]
                        .into_iter()
                        .map(std::path::PathBuf::from),
                    vec![],
                ),
            );
        let explicit_store =
            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                &dir.path().join("explicit.sqlite"),
            )
            .unwrap();
        let explicit_context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
                explicit.as_ref(),
                std::sync::Arc::new(explicit_store),
                false,
            );
        let explicit_base = WorkspaceAnalyzer::build_with_store_context_for_test(
            explicit.clone(),
            AnalyzerConfig::default(),
            explicit_context,
        )
        .unwrap();
        let js_delegate = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::javascript::JavascriptAnalyzer,
        >(explicit_base.analyzer())
        .unwrap();
        assert!(js_delegate.ignore_inputs_verified());
        let index_generation = js_delegate.inner().language_generation("javascript");
        assert!(index_generation.is_some());
        let resolver_before = resolve_js_ts_source(explicit_base.analyzer(), Language::JavaScript)
            .unwrap()
            .alias_resolver()
            .clone();
        let explicit_ts = project.file("types.d.ts");
        explicit_ts.write("declare module 'library' {}\n").unwrap();
        let explicit_skipped =
            explicit_base.update(&std::collections::BTreeSet::from([explicit_ts.clone()]));
        let skipped_resolver =
            resolve_js_ts_source(explicit_skipped.analyzer(), Language::JavaScript)
                .unwrap()
                .alias_resolver()
                .clone();
        assert!(!std::sync::Arc::ptr_eq(&resolver_before, &skipped_resolver));
        assert_eq!(answer(&explicit_skipped).0, before);
        let skipped_delegate =
            brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
                crate::analyzer::javascript::JavascriptAnalyzer,
            >(explicit_skipped.analyzer())
            .unwrap();
        assert!(skipped_delegate.ignore_inputs_verified());
        assert_eq!(
            skipped_delegate.inner().language_generation("javascript"),
            index_generation
        );
        assert!(skipped_delegate.should_receive_changed_file(Language::JavaScript, &explicit_ts));
        explicit_ts.write("export {};\n").unwrap();
        let explicit_edited =
            explicit_skipped.update(&std::collections::BTreeSet::from([explicit_ts]));
        let edited_resolver =
            resolve_js_ts_source(explicit_edited.analyzer(), Language::JavaScript)
                .unwrap()
                .alias_resolver()
                .clone();
        assert!(!std::sync::Arc::ptr_eq(&skipped_resolver, &edited_resolver));
        let explicit_fresh =
            WorkspaceAnalyzer::build_ephemeral_footgun(explicit, AnalyzerConfig::default())
                .unwrap();
        assert_eq!(answer(&explicit_edited).0, answer(&explicit_fresh).0);
        let added_ts = project.file("new.d.ts");
        // The explicit source set is fixed; the event still must reach a warm resolver.
        answer(&explicit_edited);
        let edited_delegate = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::javascript::JavascriptAnalyzer,
        >(explicit_edited.analyzer())
        .unwrap();
        assert!(edited_delegate.ignore_inputs_verified());
        assert!(edited_delegate.should_receive_changed_file(Language::JavaScript, &added_ts));
        added_ts.write("declare module 'library' {}\n").unwrap();
        let explicit_added = explicit_edited.update(&std::collections::BTreeSet::from([added_ts]));
        let added_resolver = resolve_js_ts_source(explicit_added.analyzer(), Language::JavaScript)
            .unwrap()
            .alias_resolver()
            .clone();
        assert!(!std::sync::Arc::ptr_eq(&edited_resolver, &added_resolver));
        answer(&explicit_added);
        let removed_ts = project.file("types.d.ts");
        std::fs::remove_file(removed_ts.abs_path()).unwrap();
        let explicit_deleted =
            explicit_added.update(&std::collections::BTreeSet::from([removed_ts]));
        let deleted_resolver =
            resolve_js_ts_source(explicit_deleted.analyzer(), Language::JavaScript)
                .unwrap()
                .alias_resolver()
                .clone();
        assert!(!std::sync::Arc::ptr_eq(&added_resolver, &deleted_resolver));

        let configs = InlineTestProject::new()
            .file("app.js", "import 'library';\n")
            .file("other.ts", "export {};\n")
            .file("package.json", "{}")
            .file("nested/entry.js", "import 'library';\n")
            .file("nested/tsconfig.json", r#"{"extends":"../shared.json"}"#)
            .file("shared.json", "{}")
            .build();
        let config_base = configs.certified_workspace_analyzer(AnalyzerConfig::default());
        let config_file = configs.file("app.js");
        let config_answer = |ws: &WorkspaceAnalyzer| {
            let resolver = resolve_js_ts_source(ws.analyzer(), Language::JavaScript)
                .unwrap()
                .alias_resolver();
            capture_query_reads(ws.analyzer(), || {
                resolver.npm_module_ownership(&config_file, "library", Language::JavaScript, None)
            })
        };
        assert_eq!(
            config_answer(&config_base).0,
            brokk_bifrost_js_ts::tsconfig::NpmModuleOwnership::External
        );
        // Keep alias-map warming separate from the ambient inventory's resolver.
        let alias_base = configs.certified_workspace_analyzer(AnalyzerConfig::default());
        let alias_file = configs.file("nested/entry.js");
        let alias_resolver = resolve_js_ts_source(alias_base.analyzer(), Language::JavaScript)
            .unwrap()
            .alias_resolver();
        assert!(
            alias_resolver
                .candidate_bases(&alias_file, "library")
                .is_empty()
        );
        let shared = configs.file("shared.json");
        shared
            .write(r#"{"compilerOptions":{"paths":{"library":["./local"]}}}"#)
            .unwrap();
        let (_, old_alias_reads) = capture_query_reads(alias_base.analyzer(), || {
            alias_resolver.candidate_bases(&alias_file, "library")
        });
        let (old_config_answer, old_config_reads) = config_answer(&config_base);
        assert_eq!(
            old_config_answer,
            brokk_bifrost_js_ts::tsconfig::NpmModuleOwnership::External
        );
        let config_head = config_base.update(&std::collections::BTreeSet::from([shared]));
        assert!(matches!(
            verify(
                &config_head,
                &ChangedFacts::between(&alias_base, &config_head),
                &old_alias_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));
        assert!(matches!(
            verify(
                &config_head,
                &ChangedFacts::between(&config_base, &config_head),
                &old_config_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));

        let nearest = InlineTestProject::new()
            .file("a.js", "import 'library';\n")
            .file("b.ts", "export {};\n")
            .build();
        let nearest_base = nearest.certified_workspace_analyzer(AnalyzerConfig::default());
        let nearest_file = nearest.file("a.js");
        let resolver = resolve_js_ts_source(nearest_base.analyzer(), Language::JavaScript)
            .unwrap()
            .alias_resolver();
        resolver.candidate_bases(&nearest_file, "library");
        nearest.file("tsconfig.json").write("{}").unwrap();
        let (_, nearest_reads) = capture_query_reads(nearest_base.analyzer(), || {
            resolver.npm_module_ownership(&nearest_file, "library", Language::JavaScript, None)
        });
        assert!(nearest_reads.keys().iter().any(|key| matches!(key, ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == "tsconfig.json")), "{nearest_reads:?}");
        let nearest_head = nearest_base.update(&std::collections::BTreeSet::from([
            nearest.file("tsconfig.json")
        ]));
        assert!(matches!(
            verify(
                &nearest_head,
                &ChangedFacts::between(&nearest_base, &nearest_head),
                &nearest_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));

        let js_only = InlineTestProject::with_language(Language::JavaScript)
            .file("a.js", "import 'library';\n")
            .file("package.json", "{}")
            .build();
        let js_base = js_only.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            js_base.analyzer().languages(),
            [Language::JavaScript].into_iter().collect()
        );
        let js_file = js_only.file("a.js");
        let js_host = resolve_js_ts_source(js_base.analyzer(), Language::JavaScript).unwrap();
        js_host.alias_resolver().npm_module_ownership(
            &js_file,
            "library",
            Language::JavaScript,
            None,
        );
        let (_, js_reads) = capture_query_reads(js_base.analyzer(), || {
            js_host.alias_resolver().npm_module_ownership(
                &js_file,
                "library",
                Language::JavaScript,
                None,
            )
        });
        assert_eq!(
            verify(
                &js_base,
                &ChangedFacts::between(&js_base, &js_base),
                &js_reads.keys()
            ),
            ReadVerdict::Unchanged
        );
        let added = js_only.file("new.d.ts");
        added.write("declare module 'library' {}\n").unwrap();
        let js_head = js_only.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            js_head.analyzer().languages(),
            [Language::JavaScript].into_iter().collect()
        );
        assert!(matches!(
            verify(
                &js_head,
                &ChangedFacts::between(&js_base, &js_head),
                &js_reads.keys()
            ),
            ReadVerdict::Changed(_)
        ));
    }

    #[test]
    fn path_module_whole_answers_follow_admission_and_identity() {
        for (language, extension) in [(Language::JavaScript, "js"), (Language::TypeScript, "ts")] {
            let name = format!("module.{extension}");
            let other = format!("other.{extension}");
            let fixture = InlineTestProject::with_language(language)
                .file(
                    &name,
                    "import './dependency'; export function run() { return 1; }\n",
                )
                .file(&other, "export const value = 1;\n")
                .build();
            let question = LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PathSyntheticModules,
                language,
                subject: FactSubject::Whole,
            };
            let answer = || {
                let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
                let mut memo = LookupMemo::new();
                workspace
                    .analyzer()
                    .test_hooks()
                    .reset_workspace_path_scan_count_for_test();
                let brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                    Some(first),
                ) = memo.answer(
                    &workspace,
                    LookupKind::WorkspaceFact,
                    &question,
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                )
                else {
                    panic!("admitted workspace fact")
                };
                assert_eq!(
                    memo.answer(
                        &workspace,
                        LookupKind::WorkspaceFact,
                        &question,
                        LookupReplayLimits::default(),
                        &NoSummaryAnswers
                    ),
                    brokk_bifrost_analysis::analyzer::read_verification::LookupReplayAnswer::Answer(
                        Some(first)
                    )
                );
                assert_eq!(memo.len(), 1);
                assert_eq!(
                    workspace
                        .analyzer()
                        .test_hooks()
                        .workspace_path_scan_count_for_test(),
                    1
                );
                first
            };
            let base = answer();
            fixture
                .file(&name)
                .write("// comment\nimport './dependency'; export function run() { return 2; }\n")
                .unwrap();
            fixture
                .file(&other)
                .write("export const value = 3;\n")
                .unwrap();
            assert_eq!(base, answer(), "comments and bodies are not module facts");
            fixture
                .file(&other)
                .write("import './dependency'; export const value = 3;\n")
                .unwrap();
            let admitted = answer();
            assert_ne!(base, admitted, "first structured import admits a module");
            fixture
                .file(&other)
                .write("export const value = 3;\n")
                .unwrap();
            assert_eq!(base, answer(), "last structured import removes admission");
            let added = format!("added.{extension}");
            fixture
                .file(&added)
                .write("import './dependency';\n")
                .unwrap();
            let with_added = answer();
            assert_ne!(base, with_added, "eligible file addition changes the set");
            let renamed = format!("renamed.{extension}");
            std::fs::rename(
                fixture.file(&added).abs_path(),
                fixture.file(&renamed).abs_path(),
            )
            .unwrap();
            let with_renamed = answer();
            assert_ne!(with_added, with_renamed, "renaming changes module identity");
            assert_ne!(base, with_renamed, "the renamed module remains eligible");
            std::fs::remove_file(fixture.file(&renamed).abs_path()).unwrap();
            let deleted = answer();
            assert_ne!(
                with_renamed, deleted,
                "deleting an eligible file changes the set"
            );
            assert_eq!(base, deleted, "deleting the added module restores the set");
        }
    }

    #[test]
    fn path_module_scans_record_whole_without_scope() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
        let fixture = InlineTestProject::with_language(Language::JavaScript)
            .file("module.js", "import './dependency';\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(
            workspace.analyzer(),
        )
        .unwrap();
        for cancellable in [false, true] {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            workspace
                .analyzer()
                .test_hooks()
                .reset_workspace_path_scan_count_for_test();
            for _ in 0..2 {
                let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                    if cancellable {
                        let result = analyzer
                            .inner()
                            .path_synthetic_modules_cancellable_for_test(None)
                            .unwrap();
                        assert!(result.complete);
                        assert_eq!(result.rows.len(), 1);
                    } else {
                        let result = analyzer.inner().path_synthetic_modules_for_test().unwrap();
                        assert_eq!(result.len(), 1);
                    }
                });
                let keys = reads.keys();
                assert!(
                    keys.iter().any(|key| matches!(
                        key,
                        ReadKey::Lookup {
                            question: LookupQuestion::WorkspaceFact {
                                family: WorkspaceFactFamily::PathSyntheticModules,
                                subject: FactSubject::Whole,
                                ..
                            },
                            ..
                        }
                    )),
                    "{keys:?}"
                );
                assert!(
                    !keys.iter().any(|key| matches!(key, ReadKey::Scope { .. })),
                    "{keys:?}"
                );
                assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
                assert_eq!(reads.execution_dependences(), 0, "{reads:?}");
                assert_eq!(
                    workspace
                        .analyzer()
                        .test_hooks()
                        .workspace_path_scan_count_for_test(),
                    1,
                    "warm reads must reuse the complete query authority"
                );
            }
        }
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        // Populate the cache before cancellation: a warm hit must still stop.
        assert!(
            analyzer
                .inner()
                .path_synthetic_modules_answer_digest()
                .is_some()
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let (_, reads) = capture_query_reads(workspace.analyzer(), || {
            let result = analyzer
                .inner()
                .path_synthetic_modules_cancellable_for_test(Some(&cancellation))
                .unwrap();
            assert!(!result.complete);
        });
        assert!(
            !reads.is_bounded(),
            "cancelled reads cannot certify a complete set"
        );
        let _cancelled_scope =
            AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &cancellation);
        assert_eq!(
            analyzer.inner().path_synthetic_modules_answer_digest(),
            None,
            "an interrupted head answer is unavailable, never the empty-set digest"
        );
    }

    #[test]
    fn path_module_set_preserves_body_edits_but_kept_file_reads_reject_them() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
        let fixture = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "a.js",
                "import './dep'; export function before() { return 1; }\n",
            )
            .file("b.js", "import './dep'; export function untouched() {}\n")
            .file("c.js", "import './dep'; export class Other {}\n")
            .build();
        let base = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer =
            resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(base.analyzer())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(base.analyzer());
        let set_answer = analyzer
            .inner()
            .path_synthetic_modules_answer_digest()
            .unwrap();
        assert_eq!(
            analyzer.inner().path_synthetic_module_hydrations_for_test(),
            0,
            "head verification never hydrates a module"
        );
        let (_, reads) = capture_query_reads(base.analyzer(), || {
            let kept = analyzer
                .inner()
                .path_synthetic_modules_named_for_test("a.js")
                .unwrap();
            assert_eq!(kept.len(), 1);
            assert!(
                base.analyzer()
                    .get_source(&kept[0], true)
                    .unwrap()
                    .contains("before")
            );
        });
        assert_eq!(
            analyzer.inner().path_synthetic_module_hydrations_for_test(),
            1,
            "one-name lookup hydrates one kept module, not all three candidates"
        );
        let child = base
            .analyzer()
            .all_declarations()
            .find(|unit| unit.identifier() == "before")
            .unwrap();
        let before_facts =
            brokk_bifrost_analysis::analyzer::read_ledger::declaration_facts_digest(&child, None);
        let files = reads
            .keys()
            .into_iter()
            .filter(
                |key| matches!(key, ReadKey::File {rel_path, ..} if rel_path.as_ref() == "a.js"),
            )
            .collect::<Vec<_>>();
        assert!(
            !files.is_empty(),
            "the caller must actually read a.js: {reads:?}"
        );
        fixture
            .file("a.js")
            .write("import './dep'; export class After {}\n")
            .unwrap();
        let head = fixture.workspace_analyzer(AnalyzerConfig::default());
        let head_analyzer =
            resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(head.analyzer())
                .unwrap();
        assert_eq!(
            Some(set_answer),
            head_analyzer.inner().path_synthetic_modules_answer_digest()
        );
        let child = head
            .analyzer()
            .all_declarations()
            .find(|unit| unit.identifier() == "After")
            .unwrap();
        assert_ne!(
            before_facts,
            brokk_bifrost_analysis::analyzer::read_ledger::declaration_facts_digest(&child, None)
        );
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &files),
            ReadVerdict::Unchanged,
            "the caller's File key rejects the content edit despite an equal Whole answer"
        );
    }

    #[test]
    fn path_module_set_excludes_persisted_source_admission_refusals() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
        let admitted = "import './dep'; export function run() { return 1; }\n";
        let baseline = InlineTestProject::with_language(Language::JavaScript)
            .file("module.js", admitted)
            .build();
        let base = baseline.workspace_analyzer(AnalyzerConfig::default());
        let base_analyzer =
            resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(base.analyzer())
                .unwrap();
        let expected = base_analyzer
            .inner()
            .path_synthetic_modules_answer_digest()
            .unwrap();
        // Executable syntax, not bulk string data: the structural-line proof
        // must refuse this under the default limit without changing process env.
        let refused = format!(
            "import './dep'; function bundle() {{ {} }}\n",
            "globalThis.step();"
                .repeat(brokk_bifrost_core::analyzer::common::DEFAULT_MAX_LINE_LENGTH / 10,)
        );
        let fixture = InlineTestProject::with_language(Language::JavaScript)
            .file("module.js", admitted)
            .file("minified.js", refused)
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(
            workspace.analyzer(),
        )
        .unwrap();
        let refusals = analyzer
            .inner()
            .selected_source_admission_refusals()
            .unwrap();
        assert_eq!(
            refusals.len(),
            1,
            "must prove admission actually refused the file"
        );
        assert_eq!(refusals[0].file, fixture.file("minified.js"));
        let reason: serde_json::Value = serde_json::from_str(&refusals[0].reason).unwrap();
        assert_eq!(reason["code"], "structural_line");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        workspace
            .analyzer()
            .test_hooks()
            .reset_workspace_path_scan_count_for_test();
        for _ in 0..2 {
            let (result, reads) = capture_query_reads(workspace.analyzer(), || {
                analyzer
                    .inner()
                    .path_synthetic_modules_cancellable_for_test(None)
                    .unwrap()
            });
            assert!(result.complete);
            assert_eq!(result.rows.len(), 1);
            assert_eq!(result.rows[0].source(), &fixture.file("module.js"));
            assert!(reads.is_bounded(), "{reads:?}");
            assert_eq!(
                analyzer.inner().path_synthetic_modules_answer_digest(),
                Some(expected)
            );
            assert!(scope.store_error().is_none());
        }
        assert!(scope.captured_read_incompleteness().is_empty());
        assert_eq!(
            workspace
                .analyzer()
                .test_hooks()
                .workspace_path_scan_count_for_test(),
            1
        );
    }

    #[test]
    fn path_module_failed_build_is_replayed_only_within_its_request() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
        let fixture = InlineTestProject::with_language(Language::JavaScript)
            .file("module.js", "import './dep'; export function run() {}\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = resolve_analyzer::<crate::analyzer::javascript::JavascriptAnalyzer>(
            workspace.analyzer(),
        )
        .unwrap();
        let oid = analyzer
            .inner()
            .live_snapshot()
            .oid_for_path(&fixture.file("module.js"))
            .unwrap();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner().analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "javascript"),
        );
        workspace
            .analyzer()
            .test_hooks()
            .reset_workspace_path_scan_count_for_test();
        let fresh_request = CarriedContext::current();
        let request = AnalyzerQueryScope::new(workspace.analyzer());
        let mut errors = Vec::new();
        for _ in 0..2 {
            let lookup = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            assert!(analyzer.inner().path_synthetic_modules_for_test().is_none());
            let error = lookup
                .store_error()
                .expect("each lookup must record its typed failure");
            assert!(
                error
                    .to_string()
                    .contains("path-symbol set inputs are not complete")
            );
            assert!(lookup.captured_read_incompleteness().iter().any(|reason| {
                matches!(reason, QueryReadIncomplete::StoreFailure(failure) if failure == &error)
            }));
            errors.push(error);
        }
        assert_eq!(errors[0], errors[1]);
        assert_eq!(
            workspace
                .analyzer()
                .test_hooks()
                .workspace_path_scan_count_for_test(),
            1
        );
        // An overlapping request cannot inherit the failure slot via the
        // analyzer's shared QueryReadCache. It must try its own construction.
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    fresh_request.run(|| {
                        let request = AnalyzerQueryScope::new(workspace.analyzer());
                        assert!(analyzer.inner().path_synthetic_modules_for_test().is_none());
                        assert_eq!(request.store_error(), Some(errors[0].clone()));
                    })
                })
                .join()
                .unwrap();
        });
        assert_eq!(
            workspace
                .analyzer()
                .test_hooks()
                .workspace_path_scan_count_for_test(),
            2
        );
        assert!(analyzer.inner().path_synthetic_modules_for_test().is_none());
        assert_eq!(
            workspace
                .analyzer()
                .test_hooks()
                .workspace_path_scan_count_for_test(),
            2
        );
        drop(request);
        let request = AnalyzerQueryScope::new(workspace.analyzer());
        assert!(analyzer.inner().path_synthetic_modules_for_test().is_none());
        assert!(request.store_error().is_some());
        assert_eq!(
            workspace
                .analyzer()
                .test_hooks()
                .workspace_path_scan_count_for_test(),
            3
        );
    }

    fn project() -> BuiltInlineTestProject {
        InlineTestProject::with_language(Language::TypeScript)
            .file("a.ts", "export class A {}\n")
            .file("b.ts", "export class B {}\n")
            .file("package.json", r#"{"name":"root-package","main":"a.ts"}"#)
            .build()
    }

    #[test]
    #[hardwon("#18300: mixed-language source admission recorded a mismatched workspace scope")]
    fn imported_target_membership_receipt_survives_unrelated_mixed_language_edit() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let fixture = InlineTestProject::new()
            .file(
                "app.ts",
                "import { target } from './target.ts'; target();\n",
            )
            .file("target.ts", "export function target() {}\n")
            .file("unrelated.js", "export const other = 1;\n")
            .file(".bifrostignore", "")
            .build();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
        let (answer, reads) = capture_query_reads(base.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./target.ts",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        assert!(
            matches!(answer, JsTsModuleResolution::Resolved(ref files) if files.iter().any(|f| f.rel_path() == std::path::Path::new("target.ts"))),
            "{answer:?}"
        );
        let keys = reads.keys();
        assert!(
            keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::WorkspaceFileListing,
                        language: Language::None,
                        subject: FactSubject::Whole
                    },
                    ..
                }
            )),
            "{reads:?}"
        );
        fixture
            .file("unrelated.js")
            .write("export const other = 2;\n")
            .unwrap();
        let unrelated = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            verify(&unrelated, &ChangedFacts::between(&base, &unrelated), &keys),
            ReadVerdict::Unchanged,
            "{keys:?}"
        );
        fixture.file(".bifrostignore").write("target.ts\n").unwrap();
        let excluded = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&excluded, &ChangedFacts::between(&base, &excluded), &keys),
            ReadVerdict::Unchanged,
            "target membership must invalidate the receipt"
        );
    }

    #[test]
    #[hardwon("#18300: removing an ignored import target must invalidate its incomplete answer")]
    fn ignored_import_target_deletion_invalidates_receipt() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let fixture = InlineTestProject::new()
            .file("app.ts", "import { target } from './target'; target();\n")
            .file("target.ts", "export function target() {}\n")
            .file(".bifrostignore", "target.ts\n")
            .build();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
        let (answer, reads) = capture_query_reads(base.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./target",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        assert!(
            matches!(answer, JsTsModuleResolution::Unanalyzed(_)),
            "{answer:?}"
        );
        std::fs::remove_file(fixture.file("target.ts").abs_path()).unwrap();
        let head = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &reads.keys()),
            ReadVerdict::Unchanged
        );
        let host = resolve_js_ts_source(head.analyzer(), Language::TypeScript).unwrap();
        assert!(matches!(
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./target",
                Language::TypeScript,
                Some(host.alias_resolver())
            ),
            JsTsModuleResolution::Unresolved
        ));
    }

    #[test]
    #[hardwon("#19743: Git metadata exact targets must use the replay admission authority")]
    fn git_metadata_exact_target_receipt_verifies() {
        use brokk_bifrost_core::analyzer::project_reads::{
            WorkspacePathKind, observed_path_kind_digest,
        };
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let fixture = InlineTestProject::new()
            .file("app.ts", "import './.git/HEAD';\n")
            .build();
        std::fs::create_dir_all(
            fixture
                .file("app.ts")
                .abs_path()
                .parent()
                .unwrap()
                .join(".git"),
        )
        .unwrap();
        std::fs::write(
            fixture
                .file("app.ts")
                .abs_path()
                .parent()
                .unwrap()
                .join(".git/HEAD"),
            "ref: refs/heads/main\n",
        )
        .unwrap();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
        let (answer, reads) = capture_query_reads(base.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./.git/HEAD",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        let keys = reads.keys();
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &keys),
            ReadVerdict::Unchanged,
            "{keys:?}"
        );
        assert!(
            matches!(answer, JsTsModuleResolution::InventoryUnavailable),
            "{answer:?}"
        );
        let expected = brokk_bifrost_analysis::analyzer::workspace_authority::workspace_fact_key(
            WorkspaceFactFamily::WorkspacePathKind,
            FactSubject::File {
                rel_path: ".git/HEAD".into(),
            },
            brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::from_array(
                observed_path_kind_digest(WorkspacePathKind::Refused).unwrap(),
            ),
        );
        assert!(keys.contains(&expected), "{keys:?}");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#19743: replacing an absent exact target with a FIFO left its receipt valid")]
    fn absent_exact_target_fifo_invalidates_receipt() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let fixture = InlineTestProject::new()
            .file("app.ts", "import './entry';\n")
            .build();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
        let (answer, reads) = capture_query_reads(base.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./entry",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        assert!(
            matches!(answer, JsTsModuleResolution::Unresolved),
            "{answer:?}"
        );
        assert!(
            std::process::Command::new("mkfifo")
                .arg(host.project().root().join("entry"))
                .status()
                .unwrap()
                .success()
        );
        let head = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &reads.keys()),
            ReadVerdict::Unchanged
        );
    }

    #[test]
    #[hardwon("#19474: extensionless target creation and deletion did not invalidate binder reads")]
    fn extensionless_target_changes_invalidate_receipts() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        let fixture = InlineTestProject::new()
            .file("app.ts", "import './entry';\n")
            .build();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
        let (answer, absent) = capture_query_reads(base.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./entry",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        assert!(
            matches!(answer, JsTsModuleResolution::Unresolved),
            "{answer:?}"
        );
        std::fs::write(host.project().root().join("entry"), "content").unwrap();
        let created = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(
                &created,
                &ChangedFacts::between(&base, &created),
                &absent.keys()
            ),
            ReadVerdict::Unchanged
        );
        let host = resolve_js_ts_source(created.analyzer(), Language::TypeScript).unwrap();
        let (answer, present) = capture_query_reads(created.analyzer(), || {
            resolve_js_ts_binder_module(
                host.project(),
                &file,
                "./entry",
                Language::TypeScript,
                Some(host.alias_resolver()),
            )
        });
        assert!(
            matches!(answer, JsTsModuleResolution::Unanalyzed(_)),
            "{answer:?}"
        );
        std::fs::remove_file(host.project().root().join("entry")).unwrap();
        let deleted = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(
                &deleted,
                &ChangedFacts::between(&created, &deleted),
                &present.keys()
            ),
            ReadVerdict::Unchanged
        );
    }

    #[test]
    #[hardwon("#18300: alias conflict receipts must name the competing source presence")]
    fn conflicting_alias_source_deletion_invalidates_receipt() {
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        for (config, specifier, source) in [
            (
                r#"{"compilerOptions":{"paths":{"@asset":["./x.css","./x.ts"]}}}"#,
                "@asset",
                "x.ts",
            ),
            (
                r#"{"compilerOptions":{"paths":{"local-package":["./x.css"]}}}"#,
                "local-package",
                "packages/local/index.ts",
            ),
        ] {
            let fixture = InlineTestProject::new()
                .file("app.ts", "export const app = 1;\n")
                .file("x.css", "body {}\n")
                .file("x.ts", "export const x = 1;\n")
                .file("packages/local/index.ts", "export const x = 2;\n")
                .file(
                    "packages/local/package.json",
                    r#"{"name":"local-package","main":"index.ts"}"#,
                )
                .file("tsconfig.json", config)
                .build();
            let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
            let file =
                brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
            let (answer, reads) = capture_query_reads(base.analyzer(), || {
                resolve_js_ts_binder_module(
                    host.project(),
                    &file,
                    specifier,
                    Language::TypeScript,
                    Some(host.alias_resolver()),
                )
            });
            assert!(
                matches!(answer, JsTsModuleResolution::Unanalyzed(ref target) if target.competing_source.as_ref().is_some_and(|file| file.rel_path() == std::path::Path::new(source))),
                "{specifier}: {answer:?}"
            );
            let keys = reads.keys();
            assert!(keys.iter().any(|key| matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::WorkspacePathKind, subject: FactSubject::File { rel_path }, .. }, .. } if rel_path.as_ref() == source)), "{specifier}: {keys:?}");
            assert_eq!(
                verify(&base, &ChangedFacts::between(&base, &base), &keys),
                ReadVerdict::Unchanged,
                "{specifier}"
            );
            std::fs::remove_file(fixture.file(source).abs_path()).unwrap();
            let head = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            assert_ne!(
                verify(&head, &ChangedFacts::between(&base, &head), &keys),
                ReadVerdict::Unchanged,
                "{specifier}"
            );
            let host = resolve_js_ts_source(head.analyzer(), Language::TypeScript).unwrap();
            let fresh = resolve_js_ts_binder_module(
                host.project(),
                &file,
                specifier,
                Language::TypeScript,
                Some(host.alias_resolver()),
            );
            assert!(
                matches!(fresh, JsTsModuleResolution::Resolved(ref files) if files.len() == 1 && files[0].rel_path() == std::path::Path::new("x.css")),
                "{specifier}: {fresh:?}"
            );
        }
    }

    #[test]
    #[hardwon("#2445: an unresolved relative module specifier recorded none of its probed paths")]
    fn unresolved_alias_and_relative_modules_record_every_absent_probe() {
        use brokk_bifrost_js_ts::imports::{
            js_ts_module_specifier_probed_paths, resolve_js_ts_module_specifier,
        };
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("src/app.ts", "export class App {}\n")
            .file(
                "tsconfig.json",
                r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*","fallback/*"]}}}"#,
            )
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file =
            brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "src/app.ts");
        let mut captures = Vec::new();
        for specifier in ["@/owner", "./owner"] {
            let paths = js_ts_module_specifier_probed_paths(
                host.project(),
                &file,
                specifier,
                Language::TypeScript,
                Some(host.alias_resolver()),
            );
            assert!(
                paths
                    .iter()
                    .any(|path| path.rel_path() == std::path::Path::new("src/owner.ts"))
            );
            let mut expected = paths
                .iter()
                .map(|path| ReadKey::path_absent(Language::TypeScript, rel_path_string(path)))
                .collect::<Vec<_>>();
            expected.extend(
                ["src/tsconfig.json", "src/jsconfig.json"]
                    .into_iter()
                    .map(|path| ReadKey::path_absent(Language::TypeScript, path)),
            );
            for _ in 0..2 {
                let (files, reads) = capture_query_reads(base.analyzer(), || {
                    resolve_js_ts_module_specifier(
                        host.project(),
                        &file,
                        specifier,
                        Language::TypeScript,
                        Some(host.alias_resolver()),
                    )
                });
                assert!(files.is_empty());
                assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
                assert!(
                    reads
                        .keys()
                        .iter()
                        .all(|key| !matches!(key, ReadKey::Scope { .. })),
                    "{specifier}: {reads:?}"
                );
                let mut absent = reads
                    .keys()
                    .into_iter()
                    .filter(|key| match key {
                        ReadKey::PathAbsent { .. } => true,
                        ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::JsTsModulePaths, subject: FactSubject::FileNamedMember { owner, .. }, .. }, digest, .. } => owner.as_ref() == FOLDED_MODULE_PATH_OWNER && *digest == StableDigest::from_array(brokk_bifrost_core::analyzer::project_reads::observed_path_kind_digest(brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent).unwrap()),
                        _ => false,
                    })
                    .collect::<Vec<_>>();
                absent.sort_by_key(ReadKey::canonical_digest);
                let mut expected = expected.clone();
                expected.sort_by_key(ReadKey::canonical_digest);
                assert_eq!(absent, expected, "{specifier}: {reads:?}");
                assert_eq!(
                    verify(&base, &ChangedFacts::between(&base, &base), &absent),
                    ReadVerdict::Unchanged
                );
                captures.push(absent);
            }
        }
        project
            .file("src/owner.ts")
            .write("export class Owner {}\n")
            .unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        for reads in captures {
            assert_ne!(
                verify(&head, &ChangedFacts::between(&base, &head), &reads),
                ReadVerdict::Unchanged
            );
        }
    }

    #[test]
    fn module_path_questions_replay_only_selected_answers() {
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("src/app.ts", "export class App {}\n")
            .file("unrelated.ts", "export class Unrelated {}\n")
            .file("shared.json", r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*","fallback/*"]},"lib":["es5"]}}"#)
            .file("tsconfig.json", r#"{"extends":"./shared.json"}"#)
            .build();
        project
            .file("other/tsconfig.json")
            .write(" ".repeat(1024 * 1024 + 1))
            .unwrap();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let file =
            brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "src/app.ts");
        let unrelated_file =
            brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "other/app.ts");
        assert!(
            host.alias_resolver()
                .candidate_bases(&unrelated_file, "@/owner")
                .is_empty()
        );
        let mut first = None;
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(base.analyzer(), || {
                assert_eq!(
                    host.alias_resolver().candidate_bases(&file, "@/owner"),
                    [
                        std::path::PathBuf::from("src/owner"),
                        std::path::PathBuf::from("fallback/owner"),
                        std::path::PathBuf::from("@/owner")
                    ]
                );
                assert!(
                    host.alias_resolver()
                        .effective_library_selection(&file)
                        .is_complete()
                );
            });
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert_eq!(reads.execution_dependences(), 0, "{reads:?}");
            let keys = reads.keys();
            assert_eq!(keys.len(), 2, "{reads:?}");
            assert!(
                keys.iter().all(|key| matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::JsTsModulePaths,
                            ..
                        },
                        ..
                    }
                )),
                "{reads:?}"
            );
            assert_eq!(
                verify(&base, &ChangedFacts::between(&base, &base), &keys),
                ReadVerdict::Unchanged
            );
            if let Some(first) = &first {
                assert_eq!(first, &keys);
            } else {
                first = Some(keys);
            }
        }
        let keys = first.unwrap();
        for (path, source, unchanged) in [
            (
                "unrelated.ts",
                "// unrelated\nexport class Unrelated { other() {} }\n",
                true,
            ),
            (
                "shared.json",
                "// JSONC comment\n{\"compilerOptions\":{\"baseUrl\":\".\",\"paths\":{\"@/*\":[\"src/*\",\"fallback/*\"],\"unused/*\":[\"unused/*\"]},\"lib\":[\"es5\"]}}",
                true,
            ),
            (
                "shared.json",
                r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["fallback/*","src/*"]},"lib":["es5"]}}"#,
                false,
            ),
            (
                "shared.json",
                r#"{"compilerOptions":{"baseUrl":"other","paths":{"@/*":["src/*","fallback/*"]},"lib":["es5"]}}"#,
                false,
            ),
            (
                "shared.json",
                r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*","fallback/*"]},"lib":["es2020"]}}"#,
                false,
            ),
            ("shared.json", "{ invalid", false),
        ] {
            project.file(path).write(source).unwrap();
            let head = project.workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(
                verify(&head, &ChangedFacts::between(&base, &head), &keys)
                    == ReadVerdict::Unchanged,
                unchanged,
                "{path}: {source}"
            );
        }
        project
            .file("src/tsconfig.json")
            .write(r#"{"compilerOptions":{"paths":{"@/*":["near/*"]},"lib":["dom"]}}"#)
            .unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &keys),
            ReadVerdict::Unchanged
        );
    }

    fn receiver(workspace: &WorkspaceAnalyzer) -> CodeUnit {
        workspace
            .analyzer()
            .all_declarations()
            .find(|unit| unit.is_class() && unit.identifier() == "A")
            .unwrap()
    }

    fn subject(workspace: &WorkspaceAnalyzer, family: WorkspaceFactFamily) -> FactSubject {
        if family == WorkspaceFactFamily::JsTsMemberSurface {
            FactSubject::ClassMember {
                class: unit_identity(&receiver(workspace)),
                member: "missing".into(),
            }
        } else {
            FactSubject::Whole
        }
    }

    fn captured_question(
        workspace: &WorkspaceAnalyzer,
        family: WorkspaceFactFamily,
    ) -> Vec<ReadKey> {
        let language = workspace.analyzer().languages().into_iter().next().unwrap();
        let (_, reads) = capture_query_reads(workspace.analyzer(), || {
            if family == WorkspaceFactFamily::JsTsMemberSurface {
                super::super::type_flow::member_lookup(
                    workspace,
                    language,
                    MemberAccessKind::Load,
                    &ClassIdentity::Workspace(receiver(workspace)),
                    "missing",
                );
            } else {
                assert!(
                    answer(workspace.analyzer(), family, language, &FactSubject::Whole).is_some()
                );
            }
        });
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
        let keys = reads.keys().into_iter().filter(|key| matches!(key, ReadKey::Lookup { question: LookupQuestion::WorkspaceFact { family: recorded, .. }, .. } if *recorded == family)).collect::<Vec<_>>();
        assert_eq!(keys.len(), 1, "{reads:?}");
        keys
    }

    #[test]
    #[hardwon("#19473: directory import probes were recorded as absent")]
    fn warm_usage_index_records_competing_directory_kind() {
        let fixture = InlineTestProject::new()
            .file("barrel.ts", "export * from './pkg';\n")
            .file("pkg/index.ts", "export const value = 1;\n")
            .build();
        let dir = fixture.file("pkg.ts").abs_path().to_path_buf();
        std::fs::create_dir(&dir).unwrap();
        let base = fixture.workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let cold = super::super::providers::jsts_usage_index(host).expect("cold index");
        let (warm, reads) = capture_query_reads(base.analyzer(), || {
            super::super::providers::jsts_usage_index(host).expect("warm index")
        });
        assert!(std::sync::Arc::ptr_eq(&cold, &warm), "index must be reused");
        let keys = reads.keys();
        let competing = keys.iter().filter(|key| matches!(key,
            ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::WorkspacePathKind,
                subject: FactSubject::File { rel_path }, .. }, .. } if rel_path.as_ref() == "pkg.ts"
        )).cloned().collect::<Vec<_>>();
        assert!(
            !competing.is_empty(),
            "directory observation missing: {reads:?}"
        );
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &competing),
            ReadVerdict::Unchanged
        );
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &keys),
            ReadVerdict::Unchanged
        );
        std::fs::remove_dir(&dir).unwrap();
        std::fs::write(&dir, "export const value = 2;\n").unwrap();
        let head = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &competing),
            ReadVerdict::Unchanged
        );
    }

    #[test]
    #[hardwon("#18928: foreign re-export target deletion invalidates warm usage-index reads")]
    fn warm_usage_index_records_foreign_reexport_target() {
        let fixture = InlineTestProject::new()
            .file("barrel.ts", "export * from './impl.mjs';\n")
            .file("impl.mjs", "export const value = 1;\n")
            .build();
        let base = fixture.workspace_analyzer(AnalyzerConfig::default());
        let host = resolve_js_ts_source(base.analyzer(), Language::TypeScript).unwrap();
        let cold = super::super::providers::jsts_usage_index(host).expect("cold index");
        let (warm, reads) = capture_query_reads(base.analyzer(), || {
            super::super::providers::jsts_usage_index(host).expect("warm index")
        });
        assert!(std::sync::Arc::ptr_eq(&cold, &warm), "index must be reused");
        let keys = reads.keys().into_iter().filter(|key| matches!(key,
            ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::WorkspacePathKind,
                subject: FactSubject::File { rel_path }, .. }, .. } if rel_path.as_ref() == "impl.mjs"
        )).collect::<Vec<_>>();
        assert!(!keys.is_empty(), "foreign path must be captured: {reads:?}");
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &keys),
            ReadVerdict::Unchanged
        );
        std::fs::remove_file(fixture.file("impl.mjs").abs_path()).unwrap();
        let head = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &keys),
            ReadVerdict::Unchanged
        );
    }

    #[test]
    #[hardwon("#21621: a delegated module lookup receipt must not cross omission authorities")]
    fn omission_certification_receipts_do_not_cross_authorities() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, Project};
        use brokk_bifrost_js_ts::imports::resolve_js_ts_binder_module;
        use std::sync::Arc;

        let fixture = InlineTestProject::new()
            .file("app.ts", "import './message.txt';\n")
            .file("Message.txt", "hello\n")
            .build();
        let build = |certified| {
            let project: Arc<dyn Project> = Arc::new(
                FileSetProject::from_listing(
                    fixture.root(),
                    ["app.ts", "Message.txt"]
                        .into_iter()
                        .map(std::path::PathBuf::from),
                    vec![],
                )
                .with_listing_certified(certified),
            );
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap()
        };
        let uncertified = build(false);
        let certified = build(true);
        let capture = |workspace: &WorkspaceAnalyzer| {
            let host = resolve_js_ts_source(workspace.analyzer(), Language::TypeScript).unwrap();
            let file =
                brokk_bifrost_core::analyzer::ProjectFile::new(host.project().root(), "app.ts");
            let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                resolve_js_ts_binder_module(
                    host.project(),
                    &file,
                    "./message.txt",
                    Language::TypeScript,
                    Some(host.alias_resolver()),
                )
            });
            reads.keys()
        };
        let uncertified_keys = capture(&uncertified);
        assert!(
            uncertified_keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        language: Language::None,
                        family: WorkspaceFactFamily::WorkspaceOmissionCertification,
                        subject: FactSubject::Whole,
                    },
                    ..
                }
            )),
            "{uncertified_keys:?}"
        );
        assert_ne!(
            verify(
                &certified,
                &ChangedFacts::between(&uncertified, &certified),
                &uncertified_keys
            ),
            ReadVerdict::Unchanged
        );
        let certified_keys = capture(&certified);
        assert_ne!(
            verify(
                &uncertified,
                &ChangedFacts::between(&certified, &uncertified),
                &certified_keys
            ),
            ReadVerdict::Unchanged
        );
    }

    fn verify(head: &WorkspaceAnalyzer, changed: &ChangedFacts, keys: &[ReadKey]) -> ReadVerdict {
        brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
            head,
            changed,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    }

    fn unimported_edit_is_rejected(family: WorkspaceFactFamily) {
        let project = project();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let keys = captured_question(&base, family);
        assert_eq!(
            verify(&base, &ChangedFacts::between(&base, &base), &keys),
            ReadVerdict::Unchanged
        );
        match family {
            WorkspaceFactFamily::JsTsWorkspacePackages => project
                .file("new-package/package.json")
                .write(r#"{"name":"new-package","main":"../a.ts"}"#)
                .unwrap(),
            WorkspaceFactFamily::JsTsMemberSurface => project
                .file("b.ts")
                .write("import {A} from './a'; A.prototype.missing = () => 1;\n")
                .unwrap(),
            _ => project
                .file("b.ts")
                .write("import {A} from './a'; export class B extends A {}\n")
                .unwrap(),
        }
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            verify(&head, &ChangedFacts::between(&base, &head), &keys),
            ReadVerdict::Unchanged,
            "{family:?} retained a changed answer"
        );
    }

    fn same_snapshot_is_stable(family: WorkspaceFactFamily) {
        let project = project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let question = subject(&workspace, family);
        let first = answer(
            workspace.analyzer(),
            family,
            Language::TypeScript,
            &question,
        )
        .unwrap();
        assert_eq!(
            Some(first),
            answer(
                workspace.analyzer(),
                family,
                Language::TypeScript,
                &question
            )
        );
    }

    fn leading_comment_preserves_answer(family: WorkspaceFactFamily) {
        let project = project();
        if family == WorkspaceFactFamily::JsTsReverseImports {
            project
                .file("b.ts")
                .write("import {A} from './a'; export class B {}\n")
                .unwrap();
        }
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let question = subject(&base, family);
        let first = answer(base.analyzer(), family, Language::TypeScript, &question).unwrap();
        let (path, source) = match family {
            WorkspaceFactFamily::JsTsMemberSurface => (
                "a.ts",
                "// Comment before the first declaration.\nexport class A {}\n",
            ),
            WorkspaceFactFamily::JsTsReverseImports => (
                "b.ts",
                "// Comment before the first declaration.\nimport {A} from './a'; export class B {}\n",
            ),
            _ => (
                "b.ts",
                "// Comment before the first declaration.\nexport class B {}\n",
            ),
        };
        project.file(path).write(source).unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            Some(first),
            answer(head.analyzer(), family, Language::TypeScript, &question)
        );
    }

    macro_rules! family_cases {
        ($module:ident, $family:ident) => {
            mod $module {
                use super::*;
                #[test]
                #[hardwon("#2445: workspace memo hits omitted inputs from unimported files")]
                fn unimported_answer_edit_is_rejected() {
                    unimported_edit_is_rejected(WorkspaceFactFamily::$family);
                }
                #[test]
                fn unchanged_snapshot_has_equal_answers() {
                    same_snapshot_is_stable(WorkspaceFactFamily::$family);
                }
                #[test]
                fn comment_above_first_declaration_preserves_answer() {
                    leading_comment_preserves_answer(WorkspaceFactFamily::$family);
                }
            }
        };
    }
    family_cases!(workspace_packages, JsTsWorkspacePackages);
    family_cases!(descendants, JsTsDescendants);
    family_cases!(production_descendants, JsTsProductionDescendants);
    family_cases!(reverse_imports, JsTsReverseImports);
    family_cases!(member_surface, JsTsMemberSurface);

    #[test]
    #[hardwon("#2445: an incomplete descendant index build was published as complete")]
    fn incomplete_descendant_build_returns_none_without_publication() {
        let project = project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let memo = PoolSafeMemo::new();
        let incomplete = || {
            brokk_bifrost_analysis::analyzer::common::replayable_optional_query_cache_value(
                workspace.analyzer(),
                || {
                    workspace
                        .analyzer()
                        .record_query_incomplete(QueryReadIncomplete::Cancelled);
                    Some(7_u8)
                },
            )
        };

        let failed = memo
            .get_or_try_build_wave_while(&|| true, incomplete, incomplete)
            .unwrap_err();
        assert!(failed.replay().is_none());
        assert!(!memo.is_ready(), "an incomplete answer was published");
    }

    #[test]
    #[hardwon("#2445: an incomplete reverse-import index build was published as complete")]
    fn incomplete_reverse_import_build_returns_value_without_publication() {
        let project = project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let memo = PoolSafeMemo::new();
        let incomplete = || {
            complete_reverse_import_build(workspace.analyzer(), || {
                workspace
                    .analyzer()
                    .record_query_incomplete(QueryReadIncomplete::Cancelled);
                ReverseImports {
                    index: Default::default(),
                    answer: StableDigest::sha256("partial"),
                }
            })
        };

        let returned = memo
            .get_or_try_build(incomplete, incomplete)
            .unwrap_or_else(Arc::new);
        assert!(
            returned.index.is_empty(),
            "the best-effort value is returned"
        );
        assert!(!memo.is_ready(), "an incomplete answer was published");
    }

    #[test]
    #[hardwon("#2445: warm member-surface survey reuse omitted receiver/member authority reads")]
    fn member_surface_warm_reads_name_the_receiver() {
        let project = project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        for _ in 0..2 {
            let keys = captured_question(&workspace, WorkspaceFactFamily::JsTsMemberSurface);
            assert!(
                matches!(&keys[0], ReadKey::Lookup { kind: LookupKind::WorkspaceFact, question: LookupQuestion::WorkspaceFact { subject: FactSubject::ClassMember { member, .. }, .. }, .. } if member.as_ref() == "missing")
            );
        }
    }
    #[test]
    fn javascript_authorities_record_replayable_questions() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("a.js", "export class A {}\n")
            .file("b.js", "export class B {}\n")
            .file("package.json", r#"{"name":"root-package","main":"a.js"}"#)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for family in [
            WorkspaceFactFamily::JsTsWorkspacePackages,
            WorkspaceFactFamily::JsTsDescendants,
            WorkspaceFactFamily::JsTsProductionDescendants,
            WorkspaceFactFamily::JsTsReverseImports,
            WorkspaceFactFamily::JsTsMemberSurface,
        ] {
            let keys = captured_question(&workspace, family);
            assert_eq!(
                verify(
                    &workspace,
                    &ChangedFacts::between(&workspace, &workspace),
                    &keys
                ),
                ReadVerdict::Unchanged
            );
        }
    }
    #[test]
    fn test_only_descendants_do_not_change_the_production_answer() {
        let project = project();
        project
            .file("tests/case.test.ts")
            .write("import {A} from '../a'; class TestOnly extends A {}\n")
            .unwrap();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let whole = answer(
            base.analyzer(),
            WorkspaceFactFamily::JsTsDescendants,
            Language::TypeScript,
            &FactSubject::Whole,
        )
        .unwrap();
        let production = answer(
            base.analyzer(),
            WorkspaceFactFamily::JsTsProductionDescendants,
            Language::TypeScript,
            &FactSubject::Whole,
        )
        .unwrap();
        assert_ne!(whole, production);
        project
            .file("tests/case.test.ts")
            .write("import {B} from '../b'; class TestOnly extends B {}\n")
            .unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        assert_ne!(
            Some(whole),
            answer(
                head.analyzer(),
                WorkspaceFactFamily::JsTsDescendants,
                Language::TypeScript,
                &FactSubject::Whole
            )
        );
        assert_eq!(
            Some(production),
            answer(
                head.analyzer(),
                WorkspaceFactFamily::JsTsProductionDescendants,
                Language::TypeScript,
                &FactSubject::Whole
            )
        );
    }

    /// #19593: a complete JS/TS descendant fill whose receipt is over the
    /// replay cap is retained under its own whole-workspace fact, for both
    /// scope variants, so a later lookup replays that one read instead of
    /// rebuilding the index. An edit that changes the index is never served
    /// from the retained entry.
    #[test]
    #[hardwon(
        "#19593: oversized JS/TS descendant receipts were refused and the index rebuilt per lookup"
    )]
    fn oversized_descendant_fills_are_retained_under_their_facts() {
        use brokk_bifrost_core::analyzer::ProjectFile;
        use brokk_bifrost_core::analyzer::capabilities::SourceExclusionUnavailable;
        use brokk_bifrost_core::analyzer::test_paths::is_test_like_path;

        // Two read keys per file over long paths: enough recorded input to
        // push the fill's receipt past the 1 MiB replay cap. Six 145-byte
        // segments are 875 relative bytes, so even a canonical macOS
        // `/private/var` temp root stays under PATH_MAX; 620 files keep the
        // receipt over the cap with a small margin.
        let files = 620_usize;
        let levels = 6_usize;
        let deep = "d".repeat(145);
        let prefix = vec![deep.as_str(); levels].join("/");
        let up = "../".repeat(levels);
        let mut fixture = InlineTestProject::with_language(Language::TypeScript);
        fixture = fixture.file("base.ts", "export class Base {}\n");
        for index in 0..files {
            let source = if index % 10 == 0 {
                format!(
                    "import {{Base}} from '{up}base'; export class C{index} extends Base {{}}\n"
                )
            } else {
                format!("import './missing{index}'; export class C{index} {{}}\n")
            };
            fixture = fixture.file(format!("{prefix}/mod{index}.ts"), &source);
        }
        let project = fixture.build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        // The production variant's own predicate, as the usage finder's
        // test-file exclusion states it.
        let excluded = |analyzer: &dyn IAnalyzer, file: &ProjectFile| {
            if is_test_like_path(&rel_path_string(file), Language::TypeScript) {
                return Ok(true);
            }
            analyzer.file_is_test_only(file).map_err(|reason| {
                analyzer.record_query_incomplete(reason);
                SourceExclusionUnavailable
            })
        };
        let mut retained = Vec::new();
        for fact_family in [
            WorkspaceFactFamily::JsTsDescendants,
            WorkspaceFactFamily::JsTsProductionDescendants,
        ] {
            let analyzer = base.analyzer();
            let host = resolve_js_ts_source(analyzer, Language::TypeScript).unwrap();
            let production_excluded = |file: &ProjectFile| excluded(analyzer, file);
            let scope = if fact_family == WorkspaceFactFamily::JsTsDescendants {
                DescendantIndexScope::whole_workspace(&cancellation)
            } else {
                DescendantIndexScope::excluding_sources(&cancellation, &production_excluded)
            };
            let base_unit = analyzer
                .all_declarations()
                .find(|unit| unit.identifier() == "Base")
                .expect("Base");
            let (first, first_reads) = capture_query_reads(analyzer, || descendants(host, &scope));
            let first = first.expect("the descendant index");
            let first_value = first.replay().as_ref().expect("present descendants");
            assert_eq!(
                first_value.index.answer(&base_unit).edges.len(),
                files / 10,
                "{fact_family:?}: the filling request answers from the built index"
            );
            // The fill's own receipt is over the replay cap, so the retained
            // receipt is the single covering read: an uncovered receipt of
            // this build would carry hundreds of kilobytes of keys.
            assert!(
                first.retained_receipt_bytes() < 4096,
                "{fact_family:?}: the retained receipt is the covering read, not {} bytes",
                first.retained_receipt_bytes()
            );
            let digest = first_value.answer;
            let covering = ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: fact_family,
                    language: Language::TypeScript,
                    subject: FactSubject::Whole,
                },
                digest,
            );
            let first_keys = first_reads.keys();
            assert!(
                first_keys.iter().all(|key| key == &covering),
                "{fact_family:?}: the filling request records the covering read: {first_keys:?}"
            );
            let (second, second_reads) =
                capture_query_reads(analyzer, || descendants(host, &scope));
            let second = second.expect("the retained descendant index");
            assert!(
                Arc::ptr_eq(&first, &second),
                "{fact_family:?}: the second lookup hit the retained entry instead of rebuilding"
            );
            assert_eq!(
                second
                    .replay()
                    .as_ref()
                    .expect("present descendants")
                    .answer,
                digest,
                "{fact_family:?}: the hit answers from the retained index"
            );
            let second_keys = second_reads.keys();
            assert!(
                !second_keys.is_empty() && second_keys.iter().all(|key| key == &covering),
                "{fact_family:?}: a hit records only the covering read: {second_keys:?}"
            );
            retained.push(digest);
        }

        // An edit that changes the index is never served from the retained
        // entry: the updated analyzer rebuilds and answers the new index.
        let edited = project.file(format!("{prefix}/mod1.ts"));
        edited
            .write(format!(
                "import {{Base}} from '{up}base'; export class Late extends Base {{}}\n"
            ))
            .unwrap();
        let head = base.update(&std::collections::BTreeSet::from([edited]));
        for (index, fact_family) in [
            WorkspaceFactFamily::JsTsDescendants,
            WorkspaceFactFamily::JsTsProductionDescendants,
        ]
        .into_iter()
        .enumerate()
        {
            let analyzer = head.analyzer();
            let host = resolve_js_ts_source(analyzer, Language::TypeScript).unwrap();
            let production_excluded = |file: &ProjectFile| excluded(analyzer, file);
            let scope = if fact_family == WorkspaceFactFamily::JsTsDescendants {
                DescendantIndexScope::whole_workspace(&cancellation)
            } else {
                DescendantIndexScope::excluding_sources(&cancellation, &production_excluded)
            };
            let (after, _) = capture_query_reads(analyzer, || descendants(host, &scope));
            let after = after.expect("the descendant index after the edit");
            let value = after.replay().as_ref().expect("present descendants");
            assert_ne!(
                value.answer, retained[index],
                "{fact_family:?} served a stale index after an edit"
            );
            let base_unit = analyzer
                .all_declarations()
                .find(|unit| unit.identifier() == "Base")
                .expect("Base");
            let late = analyzer
                .all_declarations()
                .find(|unit| unit.identifier() == "Late")
                .expect("Late");
            assert!(
                value.index.answer(&base_unit).edges.contains(&late),
                "{fact_family:?}: the edited class is a descendant of Base"
            );
        }
    }
}
