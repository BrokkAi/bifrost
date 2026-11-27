//! Plain extern-crate binders retain the scope used by selected crate routes.
use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::store::{
    AnalyzerStore, GenerationId, derived_publication_test_support::source_publications, epoch,
    test_support::parse_state,
};
use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;
use brokk_bifrost_test_macros::hardwon;
use git2::{ObjectType, Oid};
use std::collections::BTreeSet;
use std::sync::Arc;

fn extern_crate_project() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname='root'\nversion='0.1.0'\nedition='2021'\n\
             [workspace]\nmembers=['dep','consumer']\nresolver='2'\n\
             [dependencies]\ndep={path='dep'}\n",
        )
        .file(
            "src/lib.rs",
            "pub extern crate dep;\npub use crate::dep::target as forwarded;\n\
             pub fn run() { crate::dep::target();\ncrate::forwarded(); }\n",
        )
        .file(
            "dep/Cargo.toml",
            "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("dep/src/lib.rs", "pub fn target() {}\n")
        .file(
            "consumer/Cargo.toml",
            "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\nroot={path='..'}\n",
        )
        .file(
            "consumer/src/lib.rs",
            "pub fn run() { root::dep::target(); }\n",
        )
        .build()
}

#[test]
#[hardwon(
    "#11183: plain extern-crate binders were omitted before rooted calls and reexports resolved"
)]
fn plain_extern_crate_rooted_calls_and_local_reexport_are_complete() {
    let fixture = extern_crate_project();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    assert_local_extern_crate_routes(&workspace);
}

// #14042: the unchanged-production control at 01e42f07d4a and candidate
// 61dfc1d3085f both report external_declared_unindexed for root::dep::target.
// The selected namespace cursor is lost across the public extern reexport.
// Keep the strict whole-workspace contract as a known failure until that
// independent resolver gap is fixed; normal runs explicitly report it ignored.
#[test]
#[ignore = "known failure #14042: selected namespace cursor is lost"]
#[hardwon("#14042: qualified public extern reexports lose the selected namespace cursor")]
fn qualified_reexported_crate_namespace_preserves_complete_answers() {
    let fixture = extern_crate_project();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let mut references = local_extern_call_references();
    references.push(crate::searchtools::DefinitionReferenceQuery {
        path: "consumer/src/lib.rs".into(),
        line: Some(1),
        column: Some(27),
    });
    assert_complete_definitions(&workspace, references);
    assert_complete_incoming_calls(
        &workspace,
        extern_target_incoming_query(),
        BTreeSet::from([
            ("src/lib.rs".to_owned(), 3),
            ("src/lib.rs".to_owned(), 4),
            ("consumer/src/lib.rs".to_owned(), 1),
        ]),
    );
}

fn assert_local_extern_crate_routes(workspace: &WorkspaceAnalyzer) {
    assert_complete_definitions(workspace, local_extern_call_references());
    // Completeness here certifies only the explicitly requested root source
    // domain. The unchanged consumer remains in the fixture for #14042 above.
    let mut incoming = extern_target_incoming_query();
    incoming.paths = Some(vec!["src/lib.rs".to_owned()]);
    assert_complete_incoming_calls(
        workspace,
        incoming,
        BTreeSet::from([("src/lib.rs".to_owned(), 3), ("src/lib.rs".to_owned(), 4)]),
    );
}

fn local_extern_call_references() -> Vec<crate::searchtools::DefinitionReferenceQuery> {
    vec![
        crate::searchtools::DefinitionReferenceQuery {
            path: "src/lib.rs".into(),
            line: Some(3),
            column: Some(28),
        },
        crate::searchtools::DefinitionReferenceQuery {
            path: "src/lib.rs".into(),
            line: Some(4),
            column: Some(8),
        },
    ]
}

fn extern_target_incoming_query() -> crate::searchtools::ScanUsagesByLocationParams {
    crate::searchtools::ScanUsagesByLocationParams {
        targets: vec![crate::searchtools::ScanUsagesTarget {
            path: "dep/src/lib.rs".into(),
            line: 1,
            column: None,
            symbol: None,
        }],
        include_tests: true,
        paths: None,
        include_same_owner: true,
    }
}

fn assert_complete_definitions(
    workspace: &WorkspaceAnalyzer,
    references: Vec<crate::searchtools::DefinitionReferenceQuery>,
) {
    let expected_count = references.len();
    let definitions = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams { references },
    );
    assert_eq!(definitions.results.len(), expected_count, "{definitions:?}");
    for answer in &definitions.results {
        assert_eq!(answer.status, "resolved", "{definitions:?}");
        assert!(answer.completion.is_complete(), "{definitions:?}");
        assert_eq!(answer.definitions.len(), 1, "{definitions:?}");
        assert_eq!(answer.definitions[0].path, "dep/src/lib.rs");
        assert_eq!(answer.definitions[0].fqn.as_deref(), Some("dep.target"));
    }
}

fn assert_complete_incoming_calls(
    workspace: &WorkspaceAnalyzer,
    query: crate::searchtools::ScanUsagesByLocationParams,
    expected_calls: BTreeSet<(String, usize)>,
) {
    let incoming = crate::searchtools::scan_usages_by_location(workspace.analyzer(), query);
    assert_eq!(incoming.results.len(), 1, "{incoming:?}");
    let answer = &incoming.results[0];
    assert_eq!(answer.symbol.as_deref(), Some("dep.target"), "{incoming:?}");
    assert!(answer.completion.is_complete(), "{incoming:?}");
    let calls = answer
        .files
        .iter()
        .flat_map(|file| {
            file.hits
                .iter()
                .filter(|hit| matches!(hit.enclosing.as_str(), "root.run" | "consumer.run"))
                .map(|hit| (file.path.clone(), hit.line))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(calls, expected_calls, "{incoming:?}");
}

#[test]
#[hardwon("#11183: resolution-only refresh preserved healthy source import scopes as NULL")]
fn plain_extern_crate_routes_upgrade_healthy_prior_source_and_survive_reopen() {
    let fixture = extern_crate_project();
    // Keep the database outside the source listing, and reopen this exact file.
    let cache = tempfile::TempDir::new().unwrap();
    let database = cache.path().join("cache.sqlite");
    let adapter = RustAdapter::for_tests();
    let store = AnalyzerStore::open_persistent(&database).unwrap();
    let prior_generation = store
        .ensure_language_epoch_value(
            "rust",
            &epoch::epoch_before_bump(
                epoch::TestEpochLanguage::Rust,
                "11183-extern-crate-native-import-scope",
            ),
        )
        .unwrap();
    let mut keys = Vec::new();
    let mut historical_externs = 0;
    for path in ["src/lib.rs", "dep/src/lib.rs", "consumer/src/lib.rs"] {
        let file = fixture.file(path);
        let mut state = parse_state(&adapter, &file);
        let key = BlobKey::unvaried(
            Oid::hash_object(ObjectType::Blob, state.source.as_bytes()).unwrap(),
            "rust",
        );
        // Recreate the old producer's missing ownership in the structured
        // source facts BEFORE the normal writer seals a healthy publication.
        let mut extern_declarations = Vec::new();
        for import in &mut state.rust_usage_facts.import_targets {
            if import.is_extern_crate && !import.is_macro_use {
                assert!(import.native_scope.take().is_some(), "{import:?}");
                extern_declarations.push(
                    import
                        .source_occurrences
                        .expect("structured extern")
                        .declaration,
                );
            }
        }
        let source = state.source_facts.as_mut().expect("Rust source facts");
        for declaration in &extern_declarations {
            let context = source
                .rust_import_contexts
                .iter_mut()
                .find(|context| context.declaration == *declaration)
                .expect("extern source context");
            assert!(context.native_scope.take().is_some(), "{context:?}");
        }
        historical_externs += extern_declarations.len();
        store
            .write_parsed_blob_at_generation(&file, &key, prior_generation, &adapter, &state)
            .unwrap();
        keys.push(key);
    }
    assert_eq!(historical_externs, 1);
    assert_eq!(store.current_generation("rust").unwrap(), prior_generation);
    // This reads complete Source witnesses, so NULL is an old valid payload,
    // rather than corruption that would independently authorize a repair.
    let old_publications = source_publications(&store, &keys);
    assert_eq!(old_publications.len(), 3);
    assert_eq!(
        persisted_extern_scopes(&store, &keys[0], prior_generation),
        vec![(None, None)],
    );
    drop(store);

    let mut upgraded_generation = None;
    let mut upgraded_publications = None;
    for _ in 0..2 {
        let store = Arc::new(AnalyzerStore::open_persistent(&database).unwrap());
        let context = store_context_from_shared_store(
            fixture.project_dyn().as_ref(),
            Arc::clone(&store),
            false,
        );
        // Ordinary startup, with unchanged paths and bytes, must notice the
        // source epoch and replace the prior generation before deriving routes.
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let generation = store.current_generation("rust").unwrap();
        assert_ne!(generation, prior_generation);
        if let Some(expected) = upgraded_generation {
            assert_eq!(generation, expected, "reopening must retain the generation");
        }
        upgraded_generation = Some(generation);
        let scopes = persisted_extern_scopes(&store, &keys[0], generation);
        assert_eq!(scopes.len(), 1, "{scopes:?}");
        let (context_scope, target_scope) = scopes[0];
        assert!(context_scope.is_some(), "{scopes:?}");
        assert_eq!(context_scope, target_scope, "{scopes:?}");
        let publications = source_publications(&store, &keys);
        assert_ne!(publications, old_publications);
        if let Some(expected) = &upgraded_publications {
            assert_eq!(
                &publications, expected,
                "reopening must reuse healthy Source"
            );
        }
        upgraded_publications = Some(publications);
        assert_local_extern_crate_routes(&workspace);
        drop(workspace);
        drop(store);
    }
}

// #14762 makes the namespace scope of an activation gap part of its meaning:
// a cfg-unknown `pub extern crate dep as item;` leaves a glob-supplied value
// `item` complete, and a cfg-unknown `pub use dep as item;` does not. A
// dependent's cached value binding must follow an edit between the two, which
// changes neither the gap's kind, subject nor subject level. It must agree with
// a fresh build.
#[test]
fn extern_crate_to_use_edit_reopens_a_dependent_value_binding() {
    let provider = |declaration: &str| {
        format!("pub fn other() {{}}\n#[cfg(unknown_build_flag)]\npub {declaration} dep as item;\n")
    };
    let fixture = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[workspace]\nmembers=['dep','provider','consumer']\nresolver='2'\n",
        )
        .file(
            "dep/Cargo.toml",
            "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("dep/src/lib.rs", "pub fn direct() {}\n")
        .file(
            "provider/Cargo.toml",
            "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\ndep={path='../dep'}\n",
        )
        .file("provider/src/lib.rs", provider("extern crate"))
        .file(
            "consumer/Cargo.toml",
            "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\nprovider={path='../provider'}\n",
        )
        .file(
            "consumer/src/lib.rs",
            "mod local { pub fn item() {} }\nuse local::*;\nuse provider::*;\n\
             pub fn run() { item(); }\n",
        )
        .build();
    let item_call = || crate::searchtools::GetDefinitionParams {
        references: vec![crate::searchtools::DefinitionReferenceQuery {
            path: "consumer/src/lib.rs".into(),
            line: Some(4),
            column: Some(16),
        }],
    };
    let answer = |workspace: &WorkspaceAnalyzer| {
        let definitions =
            crate::searchtools::get_definitions_by_location(workspace.analyzer(), item_call());
        assert_eq!(definitions.results.len(), 1, "{definitions:?}");
        let answer = definitions.results.into_iter().next().unwrap();
        let fqns = answer
            .definitions
            .iter()
            .map(|definition| definition.fqn.clone())
            .collect::<Vec<_>>();
        (answer.completion.is_complete(), fqns, format!("{answer:?}"))
    };
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let (complete, fqns, detail) = answer(&workspace);
    assert!(complete, "{detail}");
    assert_eq!(fqns, [Some("consumer.local.item".to_owned())], "{detail}");

    let source = fixture.file("provider/src/lib.rs");
    source.write(provider("use")).unwrap();
    let incremental = workspace.update(&BTreeSet::from([source]));
    let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
    let (fresh_complete, _, fresh_detail) = answer(&fresh);
    assert!(!fresh_complete, "{fresh_detail}");
    let (incremental_complete, _, incremental_detail) = answer(&incremental);
    assert!(!incremental_complete, "{incremental_detail}");
}

// This checks the physical pre/post-upgrade Source payload, including the
// healthy old-generation NULL premise. It does not resolve a selected answer.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: physical Source cache inspection only; must not produce answers"
)]
fn persisted_extern_scopes(
    store: &AnalyzerStore,
    key: &BlobKey,
    generation: GenerationId,
) -> Vec<(Option<i64>, Option<i64>)> {
    let conn = store.read_conn().unwrap();
    conn.prepare(
        "SELECT context.native_scope, target.native_scope
         FROM blobs AS blob
         JOIN source_rust_import_targets AS target ON target.blob_id = blob.id
         JOIN source_rust_import_contexts AS context
           ON context.blob_id = blob.id
          AND context.declaration_occurrence_id = target.declaration_occurrence_id
         WHERE blob.blob_oid = ?1 AND blob.lang = 'rust' AND blob.generation = ?2
           AND target.is_extern_crate = 1 AND target.is_macro_use = 0",
    )
    .unwrap()
    .query_map(
        rusqlite::params![key.oid.to_string(), generation.get()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

// These are real navigation requests over Cargo fixtures. The selected-operation
// observation preserves typed causes that the public navigation schema coarsens.
mod inventory_roots {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_analysis::analyzer::resolution::batch::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionContextMetrics, SelectedResolutionLocated,
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        SelectedResolutionOperationOutcome, SelectedRustCallerReferenceOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionIdentifierRole, ResolutionSiteFact, ResolutionSiteKind,
    };
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::path::Path;

    #[derive(Debug)]
    struct ReferenceAnswer {
        spelling: String,
        public: crate::searchtools::DefinitionLookupResult,
        native_definitions: Vec<String>,
        native_answer_count: usize,
        native_details: Vec<String>,
        native_complete: bool,
        binding_complete: bool,
        reasons: Vec<ResolutionIncompleteReason>,
    }

    fn reference_answers(
        fixture: &BuiltInlineTestProject,
        source: &str,
        select: impl Fn(&ResolutionSiteFact, &str) -> bool,
    ) -> Vec<ReferenceAnswer> {
        let file = fixture.file("src/lib.rs");
        let facts =
            brokk_bifrost_analysis::native_resolution_test_support::parse_rust_resolution_facts(
                &file, source,
            );
        let mut ranges = BTreeSet::new();
        let mut selected = Vec::new();
        for identifier in &facts.identifiers {
            if identifier.role != ResolutionIdentifierRole::Reference {
                continue;
            }
            let site = &facts.sites[identifier.site.index()];
            let spelling = &source[site.start_byte..site.end_byte];
            if !select(site, spelling) || !ranges.insert((site.start_byte, site.end_byte)) {
                continue;
            }
            // The parser owns the reference range; this only converts its byte
            // coordinate to the public API's one-based line/column.
            let line = source[..site.start_byte]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            let column = source[..site.start_byte]
                .rfind('\n')
                .map_or(site.start_byte + 1, |newline| site.start_byte - newline);
            selected.push((
                site.start_byte,
                site.end_byte,
                spelling.to_owned(),
                line,
                column,
            ));
        }
        selected.sort_by_key(|site| (site.0, site.1));
        assert!(
            !selected.is_empty(),
            "no selected parser references: {source}"
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let public = crate::searchtools::get_definitions_by_location(
            workspace.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: selected
                    .iter()
                    .map(
                        |(_, _, _, line, column)| crate::searchtools::DefinitionReferenceQuery {
                            path: "src/lib.rs".into(),
                            line: Some(*line),
                            column: Some(*column),
                        },
                    )
                    .collect(),
            },
        );
        assert_eq!(public.results.len(), selected.len(), "{public:?}");
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let project = fixture.project_dyn();
        let cancellation = CancellationToken::default();
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = workspace
            .store()
            .unwrap()
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    project.as_ref(),
                    &snapshots["rust"].workspace_id,
                    snapshots.as_ref(),
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture selected operation is not ready");
        };
        selected
            .into_iter()
            .zip(public.results)
            .map(|((start, end, spelling, _, _), public)| {
                let result = operation
                    .resolve_rust_reference_for_caller_bounded(
                        Path::new("src/lib.rs"),
                        &SelectedSemanticLocator::for_reference_range(
                            "rust",
                            "src/lib.rs",
                            start,
                            end,
                        ),
                        ReceiverAnalysisBudget {
                            max_summary_expansions: usize::MAX,
                            max_resolution_rounds: usize::MAX,
                            ..ReceiverAnalysisBudget::default()
                        },
                        &cancellation,
                        &mut SelectedResolutionContextMetrics,
                        &mut ResolutionBatchMetrics::default(),
                    )
                    .unwrap();
                let BoundedResolution::Complete {
                    value:
                        SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Found(answers),
                            ),
                        ),
                    ..
                } = result
                else {
                    let actual = result.map(|outcome| match outcome {
                        SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile => {
                            "UnsupportedCallerProfile".to_owned()
                        }
                        SelectedRustCallerReferenceOutcome::Operation(operation) => match operation
                        {
                            SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Missing(inventory),
                            ) => format!("Missing({inventory:?})"),
                            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                                format!("Unavailable({reason:?})")
                            }
                            SelectedResolutionOperationOutcome::Stale(reason) => {
                                format!("Stale({reason:?})")
                            }
                            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                                format!("Cancelled({completion:?})")
                            }
                            SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Found(answers),
                            ) => format!(
                                "Found({:?})",
                                answers
                                    .iter()
                                    .map(|answer| (
                                        &answer.resolution,
                                        &answer.definitions,
                                        &answer.enumeration,
                                        &answer.named_reasons,
                                        &answer.boundary_import_names,
                                    ))
                                    .collect::<Vec<_>>()
                            ),
                        },
                    });
                    panic!("reference {spelling} did not yield native evidence: {actual:?}");
                };
                assert!(
                    !answers.is_empty(),
                    "reference {spelling} yielded no native evidence: {public:#?}"
                );
                let mut completions = Vec::new();
                for answer in &answers {
                    completions.push(answer.resolution.completion());
                    completions.push(answer.resolution.binding().completion());
                    if let Some((_, completion)) = &answer.enumeration {
                        completions.push(completion);
                    }
                    for frontier in answer.resolution.projected_frontiers() {
                        completions.push(frontier.completion());
                    }
                }
                ReferenceAnswer {
                    spelling,
                    public,
                    native_definitions: answers
                        .iter()
                        .flat_map(|answer| answer.definitions.iter().map(|unit| unit.fq_name()))
                        .collect(),
                    native_answer_count: answers.len(),
                    native_details: answers
                        .iter()
                        .map(|answer| {
                            format!(
                                "{:?}",
                                (
                                    &answer.resolution,
                                    &answer.definitions,
                                    &answer.enumeration,
                                    &answer.named_reasons,
                                    &answer.boundary_import_names,
                                )
                            )
                        })
                        .collect(),
                    native_complete: !answers.is_empty()
                        && answers.iter().all(|answer| {
                            matches!(
                                answer.resolution.completion(),
                                ResolutionCompletion::Complete
                            )
                        }),
                    binding_complete: !answers.is_empty()
                        && answers.iter().all(|answer| {
                            matches!(
                                answer.resolution.binding().completion(),
                                ResolutionCompletion::Complete
                            )
                        }),
                    reasons: completions
                        .into_iter()
                        .flat_map(|completion| match completion {
                            ResolutionCompletion::Complete => Vec::new(),
                            ResolutionCompletion::Incomplete(reasons) => {
                                reasons.iter().copied().collect()
                            }
                        })
                        .collect(),
                }
            })
            .collect()
    }

    fn indexed_fixture(edition: &str, source: &str, dependency: &str) -> BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                format!(
                    "[package]\nname='extern_cycle_root'\nversion='0.1.0'\nedition='{edition}'\n\
                         [workspace]\nmembers=['alloc']\nresolver='2'\n\
                         [dependencies]\nalloc={{path='alloc'}}\n"
                ),
            )
            .file("src/lib.rs", source)
            .file(
                "alloc/Cargo.toml",
                "[package]\nname='alloc'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("alloc/src/lib.rs", dependency)
            .build()
    }

    fn allocation_calls(root: &str, inner: &str) -> String {
        format!(
            "use {root}::{inner}::{{alloc, dealloc, Layout}};\n\
             pub unsafe fn run() {{\n let layout = Layout::new::<u8>();\n\
              let pointer = alloc(layout);\n if !pointer.is_null() {{\n\
              dealloc(pointer, layout);\n }}\n}}\n"
        )
    }

    fn allocation_dependency(inner: &str) -> String {
        format!(
            "pub mod {inner} {{\n #[derive(Clone, Copy)] pub struct Layout;\n\
             impl Layout {{ pub fn new<T>() -> Self {{ Layout }} }}\n\
             pub fn alloc(_layout: Layout) -> *mut u8 {{ 0 as *mut u8 }}\n\
             pub fn dealloc(_pointer: *mut u8, _layout: Layout) {{}}\n}}\n"
        )
    }

    fn allocation_call(site: &ResolutionSiteFact, spelling: &str) -> bool {
        site.kind == ResolutionSiteKind::CallableReference
            && matches!(spelling, "new" | "alloc" | "dealloc")
    }

    /// Like [`assert_complete_target`], for files that also carry a direct
    /// `#[macro_use] extern crate`, which adds a file-level reverse-enumeration
    /// `UnsupportedScopeOrBinder` gap (`crates/bifrost-rust/src/resolution.rs`)
    /// unrelated to forward binding completeness.
    fn assert_complete_forward_target(answer: &ReferenceAnswer, expected: &str) {
        assert_eq!(answer.native_answer_count, 1, "{answer:#?}");
        assert_eq!(
            answer.native_details.len(),
            answer.native_answer_count,
            "{answer:#?}"
        );
        assert_eq!(answer.native_definitions, [expected], "{answer:#?}");
        assert!(
            answer.native_complete && answer.binding_complete,
            "{answer:#?}"
        );
        assert_eq!(answer.public.status, "resolved", "{answer:#?}");
        assert!(answer.public.completion.is_complete(), "{answer:#?}");
        assert_eq!(answer.public.definitions.len(), 1, "{answer:#?}");
        assert_eq!(
            answer.public.definitions[0].fqn.as_deref(),
            Some(expected),
            "{answer:#?}"
        );
        assert!(
            !answer
                .reasons
                .iter()
                .any(|reason| matches!(reason, ResolutionIncompleteReason::OpenBoundary { .. })),
            "unexpected OpenBoundary on complete forward answer: {answer:#?}"
        );
    }

    fn assert_complete_target(answer: &ReferenceAnswer, expected: &str) {
        assert_eq!(answer.native_answer_count, 1, "{answer:#?}");
        assert_eq!(
            answer.native_details.len(),
            answer.native_answer_count,
            "{answer:#?}"
        );
        assert_eq!(answer.native_definitions, [expected], "{answer:#?}");
        assert!(
            answer.native_complete && answer.binding_complete,
            "{answer:#?}"
        );
        assert_eq!(answer.public.status, "resolved", "{answer:#?}");
        assert!(answer.public.completion.is_complete(), "{answer:#?}");
        assert_eq!(answer.public.definitions.len(), 1, "{answer:#?}");
        assert_eq!(
            answer.public.definitions[0].fqn.as_deref(),
            Some(expected),
            "{answer:#?}"
        );
        assert!(answer.reasons.is_empty(), "{answer:#?}");
    }

    fn assert_public_boundary_or_incomplete(answer: &ReferenceAnswer) {
        // Navigation's unresolvable_import_boundary is a conclusive boundary
        // claim: usages/get_definition's RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND
        // and RustClosedWorld::ProvedExternalBoundary document it. The optional
        // annotation from searchtools/definitions::definition_result_completion
        // does not assert native binding closure (navigation::DefinitionLookupResult).
        match answer.public.status.as_str() {
            "unresolvable_import_boundary" => assert!(
                answer
                    .public
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "unindexed_import_boundary"),
                "{answer:#?}"
            ),
            "incomplete" => assert!(!answer.public.completion.is_complete(), "{answer:#?}"),
            _ => panic!(
                "expected an explicit external boundary or honest incompleteness: {answer:#?}"
            ),
        }
    }

    #[test]
    #[hardwon(
        "#14063: extern crate RHS lookup formed a false negative cycle with ordinary alloc imports"
    )]
    fn indexed_extern_crate_allocation_calls_are_complete() {
        for (declaration, root, inner) in [
            ("extern crate alloc;", "alloc", "alloc"),
            ("extern crate alloc as heap;", "heap", "alloc"),
            ("extern crate alloc;", "alloc", "memory"),
        ] {
            let source = format!("{declaration}\n{}", allocation_calls(root, inner));
            let fixture = indexed_fixture("2021", &source, &allocation_dependency(inner));
            let answers = reference_answers(&fixture, &source, allocation_call);
            assert_eq!(answers.len(), 3, "{answers:#?}");
            for answer in &answers {
                let expected = match answer.spelling.as_str() {
                    "new" => format!("alloc.{inner}.Layout.new"),
                    name => format!("alloc.{inner}.{name}"),
                };
                assert_complete_target(answer, &expected);
            }
            // Pointer is_null has an independent receiver boundary; it is not
            // part of the three proved calls above.
        }
    }

    #[test]
    #[hardwon(
        "#14063: an unindexed extern root stayed cyclic instead of retaining its typed external boundary"
    )]
    fn unindexed_extern_crate_allocation_calls_keep_the_boundary() {
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        let source = format!(
            "extern crate alloc;\n{}",
            allocation_calls("alloc", "alloc")
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='extern_cycle_root'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let answers = reference_answers(&fixture, &source, allocation_call);
        assert_eq!(answers.len(), 3, "{answers:#?}");
        for answer in &answers {
            assert!(
                answer.native_definitions.is_empty() && answer.public.definitions.is_empty(),
                "{answer:#?}"
            );
            assert!(
                !answer.native_complete && !answer.binding_complete,
                "{answer:#?}"
            );
            assert_public_boundary_or_incomplete(answer);
            assert!(
                !answer
                    .reasons
                    .iter()
                    .any(|reason| matches!(reason, ResolutionIncompleteReason::CyclicExpansion(_))),
                "{answer:#?}"
            );
        }
        assert!(
            answers
                .iter()
                .flat_map(|answer| &answer.reasons)
                .any(|reason| matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary {
                        status: BoundaryStatus::ExternalDeclaredUnindexed,
                        ..
                    }
                )),
            "{answers:#?}"
        );
    }

    // An extern crate declaration binds its alias only in the type namespace
    // (#14762), and opens macros only for the `macro_use` form it carries
    // (#14875). When its cfg is unknown, the value `item` the glob supplies is
    // the same under both cfg outcomes; a plain extern crate also leaves a
    // glob-supplied macro `item!` complete, while a selective `#[macro_use(item)]`
    // keeps `item!` open. A conditional `use` can bind any namespace, so it
    // keeps every namespace open.
    #[test]
    fn cfg_unknown_extern_crate_leaves_the_value_namespace_complete() {
        let glob = "mod values { pub fn item() {} macro_rules! item_rules { () => {} }\n\
                    pub(crate) use item_rules as item; }\nuse values::*;\n";
        let dependency = "pub fn direct() {}\n#[macro_export]\nmacro_rules! item { () => {} }\n";
        let answers_for = |declaration: &str| {
            let source =
                format!("{glob}{declaration}pub fn run() {{ item(); item::direct(); item!(); }}\n");
            let fixture = indexed_fixture("2021", &source, dependency);
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "direct")
            });
            let spellings = answers
                .iter()
                .map(|answer| answer.spelling.as_str())
                .collect::<Vec<_>>();
            assert_eq!(spellings, ["item", "direct", "item"], "{answers:#?}");
            answers
        };
        let is_open = |answer: &ReferenceAnswer| {
            !answer.native_complete && !answer.public.completion.is_complete()
        };
        let plain = answers_for("#[cfg(unknown_build_flag)]\nextern crate alloc as item;\n");
        assert_complete_target(&plain[0], "extern_cycle_root.values.item");
        assert!(is_open(&plain[1]), "type path: {:#?}", plain[1]);
        assert_complete_target(&plain[2], "extern_cycle_root.values.item_rules");

        let selective = answers_for(
            "#[cfg(unknown_build_flag)]\n#[macro_use(item)]\nextern crate alloc as item;\n",
        );
        assert_complete_target(&selective[0], "extern_cycle_root.values.item");
        assert!(is_open(&selective[1]), "type path: {:#?}", selective[1]);
        assert!(is_open(&selective[2]), "macro: {:#?}", selective[2]);

        let answers = answers_for("#[cfg(unknown_build_flag)]\nuse alloc as item;\n");
        assert!(answers.iter().all(is_open), "{answers:#?}");
    }

    #[test]
    #[hardwon(
        "#14762: same-crate glob re-export of a cfg-unknown plain extern crate must not open the value namespace"
    )]
    fn cfg_unknown_extern_crate_through_same_crate_glob_leaves_value_complete() {
        let glob = "mod values { pub fn item() {} macro_rules! item_rules { () => {} }\n\
                    pub(crate) use item_rules as item; }\nuse values::*;\n";
        let dependency = "pub fn direct() {}\n#[macro_export]\nmacro_rules! item { () => {} }\n";
        let answers_for = |declaration: &str| {
            let source = format!(
                "{glob}mod facade {{\n{declaration}}}\nuse facade::*;\n\
                 pub fn run() {{ item(); item::direct(); item!(); }}\n"
            );
            let fixture = indexed_fixture("2021", &source, dependency);
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "direct")
            });
            let spellings = answers
                .iter()
                .map(|answer| answer.spelling.as_str())
                .collect::<Vec<_>>();
            assert_eq!(spellings, ["item", "direct", "item"], "{answers:#?}");
            answers
        };
        let is_open = |answer: &ReferenceAnswer| {
            !answer.native_complete && !answer.public.completion.is_complete()
        };
        let answers = answers_for("#[cfg(unknown_build_flag)]\npub extern crate alloc as item;\n");
        assert_complete_target(&answers[0], "extern_cycle_root.values.item");
        assert!(is_open(&answers[1]), "type path: {:#?}", answers[1]);
        assert_complete_target(&answers[2], "extern_cycle_root.values.item_rules");
        let answers = answers_for("#[cfg(unknown_build_flag)]\npub use alloc as item;\n");
        assert!(answers.iter().all(is_open), "{answers:#?}");
    }

    #[test]
    #[hardwon(
        "#14875: cfg-unknown extern crate activation gaps must split by macro_use form (blanket, selective, none, underscore)"
    )]
    fn cfg_unknown_macro_use_extern_crate_splits_value_type_and_macro_gaps() {
        let glob = "mod values {\n\
                    pub fn item() {}\n\
                    macro_rules! item_rules { () => {} }\n\
                    macro_rules! other_rules { () => {} }\n\
                    pub(crate) use item_rules as item;\n\
                    pub(crate) use other_rules as other;\n\
                    }\nuse values::*;\n";
        let dependency = "pub fn direct() {}\n\
                          #[macro_export]\nmacro_rules! item { () => {} }\n\
                          #[macro_export]\nmacro_rules! other { () => {} }\n";
        let answers_for = |declaration: &str| {
            let source = format!(
                "{glob}{declaration}\
                 pub fn run() {{ item(); item::direct(); item!(); other!(); }}\n"
            );
            let fixture = indexed_fixture("2021", &source, dependency);
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "direct" | "other")
            });
            let spellings = answers
                .iter()
                .map(|answer| answer.spelling.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                spellings,
                ["item", "direct", "item", "other"],
                "{declaration}: {answers:#?}"
            );
            answers
        };
        let is_open = |answer: &ReferenceAnswer| {
            !answer.native_complete && !answer.public.completion.is_complete()
        };

        // Blanket `#[macro_use]`: value stays complete, type alias and all macros stay open.
        let blanket =
            answers_for("#[cfg(unknown_build_flag)]\n#[macro_use]\nextern crate alloc as item;\n");
        assert_complete_forward_target(&blanket[0], "extern_cycle_root.values.item");
        assert!(is_open(&blanket[1]), "blanket type: {:#?}", blanket[1]);
        assert!(is_open(&blanket[2]), "blanket item!: {:#?}", blanket[2]);
        assert!(is_open(&blanket[3]), "blanket other!: {:#?}", blanket[3]);

        // Plain / inert attrs / empty `#[macro_use()]`: value and all glob macros stay complete; type alias stays open.
        for plain_decl in [
            "#[cfg(unknown_build_flag)]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[allow(unused_extern_crates)]\n#[no_link]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(feature = \"x\", allow(unused_extern_crates))]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[macro_use()]\nextern crate alloc as item;\n",
        ] {
            let answers = answers_for(plain_decl);
            assert_complete_target(&answers[0], "extern_cycle_root.values.item");
            assert!(is_open(&answers[1]), "{plain_decl} type: {:#?}", answers[1]);
            assert_complete_target(&answers[2], "extern_cycle_root.values.item_rules");
            assert_complete_target(&answers[3], "extern_cycle_root.values.other_rules");
        }

        // Selective `#[macro_use(item)]`: only `item!` opens; `other!` and value `item()` stay complete.
        let sel_item = answers_for(
            "#[cfg(unknown_build_flag)]\n#[macro_use(item)]\nextern crate alloc as item;\n",
        );
        assert_complete_target(&sel_item[0], "extern_cycle_root.values.item");
        assert!(is_open(&sel_item[1]), "sel_item type: {:#?}", sel_item[1]);
        assert!(is_open(&sel_item[2]), "sel_item item!: {:#?}", sel_item[2]);
        assert_complete_target(&sel_item[3], "extern_cycle_root.values.other_rules");

        // Selective `#[macro_use(other)]`: only `other!` opens; `item!` and value `item()` stay complete.
        let sel_other = answers_for(
            "#[cfg(unknown_build_flag)]\n#[macro_use(other)]\nextern crate alloc as item;\n",
        );
        assert_complete_target(&sel_other[0], "extern_cycle_root.values.item");
        assert!(
            is_open(&sel_other[1]),
            "sel_other type: {:#?}",
            sel_other[1]
        );
        assert_complete_target(&sel_other[2], "extern_cycle_root.values.item_rules");
        assert!(
            is_open(&sel_other[3]),
            "sel_other other!: {:#?}",
            sel_other[3]
        );

        // Underscore alias with selective `#[macro_use(other)]`: no type gap on `item`,
        // `other!` stays open, `item!` and value `item()` stay complete.
        let underscore_source = format!(
            "{glob}\
             mod types {{ pub mod item {{ pub fn direct() {{}} }} }}\n\
             use types::*;\n\
             #[cfg(unknown_build_flag)]\n#[macro_use(other)]\nextern crate alloc as _;\n\
             pub fn run() {{ item(); item::direct(); item!(); other!(); }}\n"
        );
        let underscore_fixture = indexed_fixture("2021", &underscore_source, dependency);
        let underscore =
            reference_answers(&underscore_fixture, &underscore_source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "direct" | "other")
            });
        assert_eq!(underscore.len(), 4, "{underscore:#?}");
        assert_complete_target(&underscore[0], "extern_cycle_root.values.item");
        assert_complete_target(&underscore[1], "extern_cycle_root.types.item.direct");
        assert_complete_target(&underscore[2], "extern_cycle_root.values.item_rules");
        assert!(
            is_open(&underscore[3]),
            "underscore other!: {:#?}",
            underscore[3]
        );
    }

    #[test]
    #[hardwon(
        "#14875: cfg_attr, nested cfg_attr, multi-attr, and malformed/unknown attributes on cfg-unknown extern crate must remain sound"
    )]
    fn cfg_unknown_extern_crate_cfg_attr_and_multi_attr_macro_use_forms() {
        let glob = "mod values {\n\
                    pub fn item() {}\n\
                    macro_rules! item_rules { () => {} }\n\
                    macro_rules! other_rules { () => {} }\n\
                    macro_rules! third_rules { () => {} }\n\
                    pub(crate) use item_rules as item;\n\
                    pub(crate) use other_rules as other;\n\
                    pub(crate) use third_rules as third;\n\
                    }\nuse values::*;\n";
        let dependency = "pub fn direct() {}\n\
                          #[macro_export]\nmacro_rules! item { () => {} }\n\
                          #[macro_export]\nmacro_rules! other { () => {} }\n\
                          #[macro_export]\nmacro_rules! third { () => {} }\n";
        let answers_for = |declaration: &str| {
            let source = format!(
                "{glob}{declaration}\
                 pub fn run() {{ item(); item!(); other!(); third!(); }}\n"
            );
            let fixture = indexed_fixture("2021", &source, dependency);
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "other" | "third")
            });
            assert_eq!(answers.len(), 4, "{declaration}: {answers:#?}");
            answers
        };
        let is_open = |answer: &ReferenceAnswer| {
            !answer.native_complete && !answer.public.completion.is_complete()
        };

        // Forms that collapse or fail closed to `All`: value complete, all three macros open.
        for all_decl in [
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(feature = \"x\", macro_use)]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(feature = \"x\", cfg_attr(feature = \"y\", macro_use))]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[macro_use(other)]\n#[macro_use]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[unknown_proc_macro]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(, macro_use(other))]\nextern crate alloc as item;\n",
        ] {
            let answers = answers_for(all_decl);
            assert_complete_forward_target(&answers[0], "extern_cycle_root.values.item");
            assert!(is_open(&answers[1]), "{all_decl} item!: {:#?}", answers[1]);
            assert!(is_open(&answers[2]), "{all_decl} other!: {:#?}", answers[2]);
            assert!(is_open(&answers[3]), "{all_decl} third!: {:#?}", answers[3]);
        }

        // Selective through `cfg_attr` and nested `cfg_attr`: only `other!` opens.
        for sel_other_decl in [
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(feature = \"x\", macro_use(other))]\nextern crate alloc as item;\n",
            "#[cfg(unknown_build_flag)]\n#[cfg_attr(feature = \"x\", cfg_attr(feature = \"y\", macro_use(other)))]\nextern crate alloc as item;\n",
        ] {
            let answers = answers_for(sel_other_decl);
            assert_complete_target(&answers[0], "extern_cycle_root.values.item");
            assert_complete_target(&answers[1], "extern_cycle_root.values.item_rules");
            assert!(
                is_open(&answers[2]),
                "{sel_other_decl} other!: {:#?}",
                answers[2]
            );
            assert_complete_target(&answers[3], "extern_cycle_root.values.third_rules");
        }

        // Multiple selective attributes union their names: `item!` and `other!` open, `third!` complete.
        let union = answers_for(
            "#[cfg(unknown_build_flag)]\n#[macro_use(item)]\n#[macro_use(other)]\nextern crate alloc as item;\n",
        );
        assert_complete_target(&union[0], "extern_cycle_root.values.item");
        assert!(is_open(&union[1]), "union item!: {:#?}", union[1]);
        assert!(is_open(&union[2]), "union other!: {:#?}", union[2]);
        assert_complete_target(&union[3], "extern_cycle_root.values.third_rules");
    }

    #[test]
    #[hardwon(
        "#14875: crate-root selective and blanket cfg-unknown macro_use extern crates must inherit to submodules even when the crate root does not bind the macro name"
    )]
    fn cfg_unknown_crate_root_selective_and_blanket_macro_use_inherit_to_submodules() {
        let dependency = "#[macro_export]\nmacro_rules! foo { () => {} }\n\
                          #[macro_export]\nmacro_rules! bar { () => {} }\n";
        let answers_for = |declaration: &str| {
            let source = format!(
                "{declaration}\
                 mod sub {{\n\
                     mod local {{\n\
                         pub fn item() {{}}\n\
                         macro_rules! foo_rules {{ () => {{}} }}\n\
                         macro_rules! bar_rules {{ () => {{}} }}\n\
                         pub(crate) use foo_rules as foo;\n\
                         pub(crate) use bar_rules as bar;\n\
                     }}\n\
                     use local::*;\n\
                     pub fn run() {{ item(); foo!(); bar!(); }}\n\
                 }}\n"
            );
            let fixture = indexed_fixture("2021", &source, dependency);
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                matches!(
                    site.kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MacroReference
                ) && matches!(spelling, "item" | "foo" | "bar")
            });
            let spellings = answers
                .iter()
                .map(|answer| answer.spelling.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                spellings,
                ["item", "foo", "bar"],
                "{declaration}: {answers:#?}"
            );
            answers
        };
        let is_open = |answer: &ReferenceAnswer| {
            !answer.native_complete && !answer.public.completion.is_complete()
        };

        // Selective `#[macro_use(foo)]`: `foo!` opens in `mod sub`, `bar!` and `item()` stay complete.
        let selective = answers_for(
            "#[cfg(unknown_build_flag)]\n#[macro_use(foo)]\nextern crate alloc as item;\n",
        );
        assert_complete_target(&selective[0], "extern_cycle_root.sub.local.item");
        assert!(
            is_open(&selective[1]),
            "sub selective foo!: {:#?}",
            selective[1]
        );
        assert_complete_target(&selective[2], "extern_cycle_root.sub.local.bar_rules");

        // Blanket `#[macro_use]`: both `foo!` and `bar!` open in `mod sub`, `item()` stays complete.
        let blanket =
            answers_for("#[cfg(unknown_build_flag)]\n#[macro_use]\nextern crate alloc as item;\n");
        assert_complete_forward_target(&blanket[0], "extern_cycle_root.sub.local.item");
        assert!(is_open(&blanket[1]), "sub blanket foo!: {:#?}", blanket[1]);
        assert!(is_open(&blanket[2]), "sub blanket bar!: {:#?}", blanket[2]);

        // Plain `extern crate`: `item()`, `foo!`, and `bar!` all stay complete in `mod sub`.
        let plain = answers_for("#[cfg(unknown_build_flag)]\nextern crate alloc as item;\n");
        assert_complete_target(&plain[0], "extern_cycle_root.sub.local.item");
        assert_complete_target(&plain[1], "extern_cycle_root.sub.local.foo_rules");
        assert_complete_target(&plain[2], "extern_cycle_root.sub.local.bar_rules");
    }

    #[test]
    #[hardwon(
        "#14875: pre-migration NULL macro_use_scope on an extern crate must fail closed to All, never None"
    )]
    fn pre_migration_null_macro_use_scope_fails_closed_to_all() {
        let source = "mod values {\n\
                      pub fn item() {}\n\
                      macro_rules! item_rules { () => {} }\n\
                      macro_rules! other_rules { () => {} }\n\
                      pub(crate) use item_rules as item;\n\
                      pub(crate) use other_rules as other;\n\
                      }\n\
                      use values::*;\n\
                      #[cfg(unknown_build_flag)]\n\
                      extern crate alloc as item;\n\
                      pub fn run() { item(); item::direct(); item!(); other!(); }\n";
        let dependency = "pub fn direct() {}\n\
                          #[macro_export]\nmacro_rules! item { () => {} }\n\
                          #[macro_export]\nmacro_rules! other { () => {} }\n";
        let fixture = indexed_fixture("2021", source, dependency);
        let cache = tempfile::tempdir().unwrap();
        let db_path = cache.path().join("pre-migration-macro-use.sqlite");
        let build = || {
            let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
            let context = store_context_from_shared_store(
                fixture.project_dyn().as_ref(),
                Arc::clone(&store),
                false,
            );
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                fixture.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            (store, workspace)
        };
        let query = |workspace: &WorkspaceAnalyzer| {
            let call_line = source.lines().count();
            let line_text = source.lines().last().unwrap();
            let col = |needle: &str| line_text.find(needle).unwrap() + 1;
            let req = crate::searchtools::GetDefinitionParams {
                references: vec![
                    crate::searchtools::DefinitionReferenceQuery {
                        path: "src/lib.rs".into(),
                        line: Some(call_line),
                        column: Some(col("item()")),
                    },
                    crate::searchtools::DefinitionReferenceQuery {
                        path: "src/lib.rs".into(),
                        line: Some(call_line),
                        column: Some(col("direct()")),
                    },
                    crate::searchtools::DefinitionReferenceQuery {
                        path: "src/lib.rs".into(),
                        line: Some(call_line),
                        column: Some(col("item!()")),
                    },
                    crate::searchtools::DefinitionReferenceQuery {
                        path: "src/lib.rs".into(),
                        line: Some(call_line),
                        column: Some(col("other!()")),
                    },
                ],
            };
            crate::searchtools::get_definitions_by_location(workspace.analyzer(), req).results
        };

        // First build populates macro_use_scope = 0: value and both macros are complete.
        let (store, workspace) = build();
        let initial = query(&workspace);
        assert!(initial[0].completion.is_complete(), "value: {initial:#?}");
        assert!(!initial[1].completion.is_complete(), "type: {initial:#?}");
        assert!(initial[2].completion.is_complete(), "item!: {initial:#?}");
        assert!(initial[3].completion.is_complete(), "other!: {initial:#?}");
        drop(workspace);
        drop(store);

        // Simulate a pre-migration store whose extern crate row still has NULL
        // macro_use_scope / macro_use_names, and clear derived summaries/topologies
        // so reopening re-derives against the NULL row without republishing source facts.
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let trigger_sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master
                     WHERE type = 'trigger'
                       AND name = 'source_rust_import_contexts_no_update_after_seal'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 DROP TRIGGER source_rust_import_contexts_no_update_after_seal;
                 UPDATE source_rust_import_contexts
                 SET macro_use_scope = NULL, macro_use_names = NULL;
                 DELETE FROM resolution_unit_summary_versions;
                 DELETE FROM rust_resolution_unit_summary_versions;
                 DELETE FROM rust_package_route_unit_inputs;
                 DELETE FROM rust_crate_versions;
                 DELETE FROM rust_crate_reconciliations;
                 DELETE FROM resolution_unit_summaries;
                 DELETE FROM rust_crate_topologies;
                 DELETE FROM surface_sets;",
            )
            .unwrap();
            conn.execute_batch(&trigger_sql).unwrap();
        }

        let (_store, reopened) = build();
        let legacy = query(&reopened);
        assert!(
            legacy[0].completion.is_complete(),
            "NULL macro_use_scope must still leave value complete: {legacy:#?}"
        );
        assert!(
            !legacy[1].completion.is_complete(),
            "NULL macro_use_scope must keep type open: {legacy:#?}"
        );
        assert!(
            !legacy[2].completion.is_complete(),
            "NULL macro_use_scope must fail closed to All on item!: {legacy:#?}"
        );
        assert!(
            !legacy[3].completion.is_complete(),
            "NULL macro_use_scope must fail closed to All on other!: {legacy:#?}"
        );
    }

    #[test]
    fn extern_crate_alias_cannot_supply_another_extern_crate() {
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        let source = "extern crate alloc as heap;\nextern crate heap as fabricated;\n\
                      pub fn run() { heap::direct(); fabricated::manufactured(); }\n";
        let fixture = indexed_fixture(
            "2021",
            source,
            "pub fn direct() {} pub fn manufactured() {}\n",
        );
        let answers = reference_answers(&fixture, source, |site, spelling| {
            site.kind == ResolutionSiteKind::CallableReference
                && matches!(spelling, "direct" | "manufactured")
        });
        assert_eq!(answers.len(), 2, "{answers:#?}");
        assert_complete_target(&answers[0], "alloc.direct");
        let missing = &answers[1];
        assert!(
            missing.native_definitions.is_empty() && missing.public.definitions.is_empty(),
            "{missing:#?}"
        );
        assert!(
            !missing.native_complete && !missing.binding_complete,
            "{missing:#?}"
        );
        assert_public_boundary_or_incomplete(missing);
        assert!(
            missing.reasons.iter().any(|reason| matches!(
                reason,
                ResolutionIncompleteReason::OpenBoundary {
                    status: BoundaryStatus::ExternalDeclaredUnindexed,
                    ..
                }
            )),
            "{missing:#?}"
        );
        assert!(
            !missing
                .reasons
                .iter()
                .any(|reason| matches!(reason, ResolutionIncompleteReason::CyclicExpansion(_))),
            "{missing:#?}"
        );
    }

    #[test]
    fn extern_crate_aliases_keep_module_and_block_owners_in_every_edition() {
        let source = "extern crate alloc as _;\npub fn direct() {}\n\
                      mod inner { extern crate alloc as heap; pub fn run() { heap::direct(); } }\n\
                      pub fn first() { extern crate alloc as heap; heap::direct(); }\n\
                      pub fn second() { extern crate self as heap; heap::direct(); }\n\
                      pub fn outside() { heap::direct(); }\n";
        for edition in ["2015", "2018", "2021"] {
            let fixture = indexed_fixture(edition, source, "pub fn direct() {}\n");
            let answers = reference_answers(&fixture, source, |site, spelling| {
                site.kind == ResolutionSiteKind::CallableReference && spelling == "direct"
            });
            assert_eq!(answers.len(), 4, "edition={edition}: {answers:#?}");
            assert_complete_target(&answers[0], "alloc.direct");
            assert_complete_target(&answers[1], "alloc.direct");
            // The existing #11265/#11745 policy control permits an independent
            // incomplete self-alias answer. Pin its actual target and absence
            // of this false cycle without broadening that completion contract.
            let own = &answers[2];
            assert_eq!(
                own.native_definitions,
                ["extern_cycle_root.direct"],
                "{own:#?}"
            );
            assert_eq!(own.public.definitions.len(), 1, "{own:#?}");
            assert_eq!(
                own.public.definitions[0].fqn.as_deref(),
                Some("extern_cycle_root.direct"),
                "{own:#?}"
            );
            assert!(
                !own.reasons
                    .iter()
                    .any(|reason| matches!(reason, ResolutionIncompleteReason::CyclicExpansion(_))),
                "{own:#?}"
            );
            // Neither the underscore root declaration nor the nested/block
            // heap aliases creates a module-wide heap binding.
            assert!(
                answers[3].native_definitions.is_empty()
                    && answers[3].public.definitions.is_empty(),
                "edition={edition}: {answers:#?}"
            );
        }
    }

    #[test]
    fn ordinary_import_shadowing_cycle_is_not_suppressed() {
        let source = "mod z { pub struct T; }\n\
                      mod a { pub use crate::b::T; pub use crate::z::*; }\n\
                      mod b { pub use crate::a::*; }\n\
                      pub fn probe() { let _: z::T = a::T; }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='shadowing_cycle'\nversion='0.0.0'\nedition='2021'\n[workspace]\n",
            )
            .file("src/lib.rs", source)
            .build();
        let answers = reference_answers(&fixture, source, |_, spelling| spelling == "T");
        assert!(
            answers.iter().any(|answer| {
                !answer.public.completion.is_complete()
                    && answer.reasons.iter().any(|reason| {
                        matches!(reason, ResolutionIncompleteReason::CyclicExpansion(_))
                    })
            }),
            "{answers:#?}"
        );
    }

    // Select the fixture's parameter and body through its grammar;
    // byte offsets from a previous source variant are never reused.
    fn allocated_ranges(source: &str) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut selected = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "function_item"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| name.utf8_text(source.as_bytes()).unwrap() == "allocated")
            {
                let parameters = node.child_by_field_name("parameters").unwrap();
                let mut cursor = parameters.walk();
                let parameter = parameters
                    .named_children(&mut cursor)
                    .find(|child| child.kind() == "parameter")
                    .unwrap();
                let ty = parameter.child_by_field_name("type").unwrap();
                let body = node.child_by_field_name("body").unwrap();
                assert!(
                    selected
                        .replace((ty.byte_range(), body.byte_range()))
                        .is_none()
                );
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        selected.expect("the wrapper fixture has one allocated function")
    }

    #[test]
    #[hardwon(
        "#14063: an ancestor alloc obligation invented alloc.Box and made a proved Service receiver incomplete"
    )]
    fn full_wrapper_fixture_alloc_std_and_bare_receivers_are_complete() {
        const ORIGINAL: &str = "\
use std::boxed::Box as Heap;\n\
pub mod empty { pub struct Other; }\n\
use crate::empty::*;\n\
pub struct Service;\n\
impl Service { pub fn run(&self) {} }\n\
pub fn allocated(value: alloc::boxed::Box<Service>) { value.run(); }\n\
extern crate alloc;\n";
        const MANIFEST: &str = "\
[package]\n\
name = \"wrapper_identity\"\n\
version = \"0.1.0\"\n\
edition = \"2024\"\n";
        let (type_range, _) = allocated_ranges(ORIGINAL);
        for (label, replacement) in [
            ("alloc", "alloc::boxed::Box<Service>"),
            ("std", "std::boxed::Box<Service>"),
            ("bare", "Box<Service>"),
            ("alias", "Heap<Service>"),
        ] {
            let mut source = ORIGINAL.to_owned();
            source.replace_range(type_range.clone(), replacement);
            let (_, body_range) = allocated_ranges(&source);
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", MANIFEST)
                .file("src/lib.rs", &source)
                .build();
            let answers = reference_answers(&fixture, &source, |site, spelling| {
                spelling == "run" && body_range.contains(&site.start_byte)
            });
            assert_eq!(answers.len(), 1, "{label}: {answers:#?}");
            assert_complete_target(&answers[0], "wrapper_identity.Service.run");
        }

        // Even a cfg-gated extern crate beside a same-scope glob must not
        // hijack the glob's resolution_paths token for `alloc`.
        let cfg_source = ORIGINAL.replace(
            "extern crate alloc;",
            "#[cfg(not(test))]\nextern crate alloc;",
        );
        let (_, cfg_body_range) = allocated_ranges(&cfg_source);
        let cfg_fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", MANIFEST)
            .file("src/lib.rs", &cfg_source)
            .build();
        let cfg_answers = reference_answers(&cfg_fixture, &cfg_source, |site, spelling| {
            spelling == "run" && cfg_body_range.contains(&site.start_byte)
        });
        assert_eq!(cfg_answers.len(), 1, "cfg extern crate: {cfg_answers:#?}");
        assert_complete_target(&cfg_answers[0], "wrapper_identity.Service.run");
    }

    #[test]
    #[hardwon(
        "#14063: TYPE presence on unindexed extern crate suppressed macro-scope external_dependency gaps"
    )]
    fn unindexed_macro_use_extern_crate_preserves_macro_scope_gap() {
        for (label, manifest, lib_rs, dep_lib, expected_subject, expected_open) in [
            (
                "alloc without Cargo dependency",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
                "#[macro_use]\nextern crate alloc;\npub mod inner {}\n",
                None,
                Some("crate::alloc"),
                true,
            ),
            (
                "aliased alloc beside local mod alloc",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
                "mod alloc {}\n#[macro_use]\nextern crate alloc as a;\npub mod inner {}\n",
                None,
                Some("crate::a"),
                true,
            ),
            (
                "unindexed Cargo dependency after self alias",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep='1'\n",
                "extern crate self as dep;\n#[macro_use]\nextern crate dep as actual_dep;\npub mod inner {}\n",
                None,
                Some("crate::actual_dep"),
                true,
            ),
            (
                "pub macro_use alloc beside same-named pub fn",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
                "#[macro_use]\npub extern crate alloc;\npub fn alloc() {}\npub mod inner {}\n",
                None,
                Some("crate::alloc"),
                true,
            ),
            (
                "indexed Cargo dependency stays closed",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='dep'}\n",
                "#[macro_use]\nextern crate dep;\npub mod inner {}\n",
                Some("pub fn item() {}\n"),
                None,
                false,
            ),
        ] {
            let mut builder = InlineTestProject::new()
                .file("Cargo.toml", manifest)
                .file("src/lib.rs", lib_rs);
            if let Some(dep_src) = dep_lib {
                builder = builder
                    .file(
                        "dep/Cargo.toml",
                        "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n",
                    )
                    .file("dep/src/lib.rs", dep_src);
            }
            let project = builder.build();
            let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
            let store = analyzer.store().expect("fixture builds a store");
            let conn = store.conn.lock().expect("fixture store lock");
            brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
                .unwrap();
            brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
                &conn,
            );
            brokk_bifrost_analysis::analyzer::store::rust_crates::register_point_export_functions(
                &conn,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
                [],
            )
            .unwrap();
            brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            let (topology, summary_id, blob): (i64, i64, i64) = conn
                .query_row(
                    "SELECT c.topology_id, u.summary_id, c.blob_id
                     FROM selected_rust_crate_containers c
                     JOIN selected_rust_unit_summaries u ON u.topology_id=c.topology_id
                     WHERE c.container_path='crate' AND c.rel_path='src/lib.rs'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')",
                [blob],
            )
            .unwrap();
            conn.execute_batch(
                brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL,
            )
            .unwrap();
            let gap_subjects: Vec<String> = conn
                .prepare(
                    "SELECT subject FROM main.rust_resolution_unit_summary_gaps
                     WHERE summary_id=?1 AND gap_kind='external_dependency'
                     ORDER BY subject",
                )
                .unwrap()
                .query_map([summary_id], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            if let Some(subject) = expected_subject {
                assert!(
                    gap_subjects.iter().any(|found| found == subject),
                    "{label}: missing external_dependency gap {subject}: {gap_subjects:?}"
                );
            } else {
                assert!(
                    gap_subjects.is_empty(),
                    "{label}: unexpected external_dependency gaps: {gap_subjects:?}"
                );
            }
            for module in ["crate", "crate::inner"] {
                let helper_scope_open = conn
                    .prepare(
                        brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::UNINDEXED_SCOPE,
                    )
                    .unwrap()
                    .exists(rusqlite::params![
                        topology,
                        module,
                        "macro",
                        "helper_attr",
                        topology,
                        module
                    ])
                    .unwrap();
                assert_eq!(
                    helper_scope_open, expected_open,
                    "{label} ({module}): UNINDEXED_SCOPE mismatch"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#14063: IMPORT_ROOT_NAME matched same-scope extern crate rows and suppressed ExternalDeclaredUnindexed on single-segment use"
    )]
    fn cfg_inactive_extern_crate_does_not_hijack_single_segment_use_root() {
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        let source = "\
pub mod inner {\n\
    #[cfg(any())]\n\
    extern crate dep as Alias;\n\
    use unindexed_ext as Alias;\n\
    pub fn probe(_: Alias::Item) {}\n\
}\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='dep'}\n",
            )
            .file("src/lib.rs", source)
            .file(
                "dep/Cargo.toml",
                "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("dep/src/lib.rs", "pub struct Item;\n")
            .build();
        let answers = reference_answers(&fixture, source, |site, spelling| {
            site.kind == ResolutionSiteKind::TypeReference && matches!(spelling, "Alias" | "Item")
        });
        assert_eq!(answers.len(), 2, "{answers:#?}");
        for answer in &answers {
            assert!(
                answer.native_definitions.is_empty() && answer.public.definitions.is_empty(),
                "{answer:#?}"
            );
            assert!(
                !answer.native_complete,
                "unindexed single-segment use must stay open: {answer:#?}"
            );
            assert!(
                answer.reasons.iter().any(|reason| matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary {
                        status: BoundaryStatus::ExternalDeclaredUnindexed,
                        ..
                    }
                )),
                "inactive extern crate hijacked IMPORT_ROOT_NAME and dropped ExternalDeclaredUnindexed: {answer:#?}"
            );
        }
    }
}
