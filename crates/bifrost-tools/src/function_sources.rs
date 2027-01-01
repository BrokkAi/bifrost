//! Read-only inventory of callable declaration sites from an analyzer generation.

use brokk_bifrost_analysis::analyzer::i_analyzer::{
    AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
};
use brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::analyzer::query_batch::{
    KnownNonIndexedReason, SourceAdmissionRefusalCode,
};
use brokk_bifrost_core::analyzer::tree_walk::expanded_comment_start;
use brokk_bifrost_core::path_utils;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::searchtools::scan_usages::declaration_test_status;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListFunctionSourcesParams {
    pub paths: Option<Vec<String>>,
    #[serde(default = "include_tests_default")]
    pub include_tests: bool,
}

impl Default for ListFunctionSourcesParams {
    fn default() -> Self {
        Self {
            paths: None,
            include_tests: true,
        }
    }
}

const fn include_tests_default() -> bool {
    true
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FunctionSource {
    pub declaration_id: String,
    pub site_id: String,
    pub fq_name: String,
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub language: String,
    pub rel_path: String,
    pub blob_oid: String,
    /// Declaration coordinates, before attached-comment expansion (one-based lines).
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    /// Null when the test classification was unavailable; a request that
    /// excludes tests then reports the reason as incompleteness (#11385).
    pub is_test: Option<bool>,
    /// `body_normalized_token_count` estimates callable body size from syntax
    /// tokens. It excludes the signature, outer block delimiters, comments,
    /// whitespace-only leaves, comma and semicolon tokens, and optional leading
    /// TypeScript union and intersection operators. Plain literals count once.
    /// For interpolated strings, the count includes embedded syntax and ignores
    /// surrounding text and quotes. Nested functions contribute to the enclosing
    /// body. Changes to syntax such as adding grouping parentheses can change the
    /// count. Counts are approximate across languages. The value is null for
    /// bodyless declarations, syntax recovery and unsupported languages.
    pub body_normalized_token_count: Option<u32>,
    /// Exact indexed text, extended backwards to attached comments.
    pub source: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SkippedFunctionSourceFile {
    pub rel_path: String,
    /// Admission refusals use `source_admission_refused: <code>` (binary,
    /// proof_rejected, structural_line, budget); read failures use `no indexed source`
    /// or `no blob OID`.
    pub reason: String,
}

#[derive(Debug, Default, Serialize, JsonSchema)]
pub struct FunctionSourcesSummary {
    /// Files contributing at least one record.
    pub file_count: usize,
    pub record_count: usize,
    pub skipped_files: Vec<SkippedFunctionSourceFile>,
}

#[derive(Debug, Default, Serialize, JsonSchema)]
pub struct ListFunctionSourcesResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,

    pub summary: FunctionSourcesSummary,
    pub records: Vec<FunctionSource>,
}

impl crate::searchtools::summaries::ReadCompleted for ListFunctionSourcesResult {
    fn reports_complete(&self) -> bool {
        self.incomplete.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.incomplete.push(reason.into());
    }
}

/// Inventory one analyzer generation. All grouping and output live only for this query;
/// each file's indexed source is fetched once and dropped after its records are built.
pub fn list_function_sources(
    analyzer: &dyn IAnalyzer,
    params: ListFunctionSourcesParams,
) -> ListFunctionSourcesResult {
    // The inventory needs each declaration's name and test verdict, not its
    // resolution. Rust reads both from the source walk of the Cargo targets,
    // so a cold workspace does not prepare Rust resolution for this request.
    // The retry below still runs for a request the source reader cannot serve.
    let _source_placement = AnalyzerQueryScope::with_source_declaration_placement(analyzer);
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        None,
        || list_function_sources_once(analyzer, params.clone()),
        |result, _| {
            crate::searchtools::summaries::ReadCompleted::mark_read_incomplete(
                result,
                crate::searchtools::summaries::SummaryIncompleteReason::StructureUnavailable,
            )
        },
    )
}

fn canonical_requested_file(root: &std::path::Path, path: &str) -> Option<ProjectFile> {
    if std::path::Path::new(path).is_absolute() {
        return None;
    }
    let file = ProjectFile::new(root, path);
    (path_utils::rel_path_string(&file) == *path).then_some(file)
}

// Match path_utils::rel_path_string without constructing a ProjectFile from
// an unvalidated refusal path. The workspace slash formatter preserves Unix backslashes.
fn refusal_display_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

// A display key has one owner, multiple owners (None), or no certified owner
// (absent). Even a file without callable declarations can share a key.
fn workspace_refusal_owners(
    analyzer: &dyn IAnalyzer,
    inventory: &FileDeclarationsInventory,
) -> HashMap<String, Option<std::path::PathBuf>> {
    use brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason;
    let indexed = analyzer.indexed_source_files();
    let mut gaps = indexed
        .incomplete_reasons
        .iter()
        .filter_map(|reason| match reason {
            QueryIncompleteReason::SourceAdmissionRefusal { path } => Some(path.as_path()),
            _ => None,
        })
        .collect::<Vec<_>>();
    gaps.sort_unstable();
    for path in &gaps {
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
            format!("source {path:?} was refused admission and was not searched").into(),
        ));
    }
    let mut owners = HashMap::new();
    // Indexed inventories name unaccounted membership with an unknown
    // inventory reason. Live OID refusals alone can make the batch incomplete
    // while still naming every missing path. Only those gaps can be included
    // in the collision check below.
    if inventory.refused.is_empty()
        || (!indexed.complete && gaps.is_empty())
        || gaps.len() != indexed.incomplete_reasons.len()
    {
        return owners;
    }
    let paths = indexed
        .rows
        .iter()
        .map(|file| file.rel_path())
        .chain(
            indexed
                .known_non_indexed
                .iter()
                .chain(&inventory.refused)
                .map(|entry| entry.path()),
        )
        .chain(gaps);
    for path in paths {
        owners
            .entry(refusal_display_path(path))
            .and_modify(|owner| {
                if owner.as_deref() != Some(path) {
                    *owner = None;
                }
            })
            .or_insert_with(|| Some(path.to_path_buf()));
    }
    owners
}

fn list_function_sources_once(
    analyzer: &dyn IAnalyzer,
    params: ListFunctionSourcesParams,
) -> ListFunctionSourcesResult {
    list_function_sources_with_selection(analyzer, params, |paths| match paths {
        // #12226 will supply both from all_declarations_answer().
        None => brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome::Found(
            FileDeclarationsInventory {
                units: analyzer.all_declarations().collect(),
                refused: analyzer
                    .known_refused_sources()
                    .into_iter()
                    .filter_map(|(_, entry)| {
                        matches!(
                            entry.reason(),
                            KnownNonIndexedReason::SourceAdmissionRefused { .. }
                        )
                        .then_some(entry)
                    })
                    .collect(),
            },
        ),
        Some(paths) => {
            let root = analyzer.project().root();
            // Report invalid paths in stable order too.
            let mut paths = paths.iter().collect::<Vec<_>>();
            paths.sort_unstable();
            let mut files = paths.into_iter().filter_map(|path| {
                let file = canonical_requested_file(root, path);
                if file.is_none() {
                    analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                        format!("requested path {path:?} is not a canonical workspace-relative path; it cannot name an indexed file").into(),
                    ));
                }
                file
            }).collect::<Vec<_>>();
            let languages = analyzer.languages();
            files.retain(|file| {
                if languages.contains(&Language::from_path(file.rel_path()))
                    || (!languages.is_empty() && analyzer.owns_source_file(file))
                {
                    return true;
                }
                // An added file can introduce a language for which the selected
                // generation has no delegate yet. Preserve adopted include-file
                // ownership without starting another analyzer or scanning disk.
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    format!(
                        "requested path `{}` has no selected source analyzer; it is not indexed in this generation",
                        path_utils::rel_path_string(file),
                    )
                    .into(),
                ));
                false
            });
            analyzer.declarations_for_files_answer(&files)
        }
    })
}

fn list_function_sources_with_selection(
    analyzer: &dyn IAnalyzer,
    params: ListFunctionSourcesParams,
    select: impl FnOnce(
        &Option<HashSet<String>>,
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        FileDeclarationsInventory,
    >,
) -> ListFunctionSourcesResult {
    let scope = if params.paths.is_some() {
        AnalyzerQueryScope::capturing_read_incompleteness(analyzer)
    } else {
        AnalyzerQueryScope::new(analyzer)
    };
    let root = analyzer.project().root();
    let requested_files = params.paths.as_ref().map(|paths| {
        paths
            .iter()
            .filter_map(|path| canonical_requested_file(root, path))
            .collect::<HashSet<_>>()
    });
    let paths = params
        .paths
        .map(|paths| paths.into_iter().collect::<HashSet<_>>());
    // A mixed path batch must name every unindexed path even when a different
    // source gap was observed first. Whole-workspace requests retain their
    // existing first-reason result and do not capture every workspace gap.
    let incomplete = || {
        if paths.is_some() {
            scope
                .captured_read_incompleteness()
                .into_iter()
                .map(crate::result_incomplete::ToolResultIncomplete::from)
                .collect()
        } else {
            let mut items = crate::result_incomplete::query_read_incomplete(&scope);
            let mut languages = analyzer.source_publication_incomplete_languages();
            languages.sort();
            languages.dedup();
            for owner in languages {
                let item = crate::result_incomplete::ToolResultIncomplete::from(
                    QueryReadIncomplete::SemanticEvidenceUnavailable(
                        format!("{owner:?} workspace source inventory is incomplete; some sources were not searched").into(),
                    ),
                );
                if !items.contains(&item) {
                    items.push(item);
                }
            }
            items
        }
    };
    let mut by_file: HashMap<ProjectFile, Vec<(CodeUnit, Option<bool>)>> = HashMap::new();
    let answer = select(&paths);
    let mut inventory = match answer.into_inventory_result() {
        Ok(inventory) => inventory,
        Err(reason) => {
            analyzer.record_query_incomplete(reason);
            return ListFunctionSourcesResult {
                incomplete: incomplete(),
                ..ListFunctionSourcesResult::default()
            };
        }
    };
    analyzer.with_batched_route_reads(&mut || {
        for unit in inventory.units.drain(..) {
            if unit.is_synthetic() || !unit.is_function() {
                continue;
            }
            let file = unit.source();
            let rel_path = path_utils::rel_path_string(file);
            if paths
                .as_ref()
                .is_some_and(|paths| !paths.contains(&rel_path))
            {
                continue;
            }
            // An unclassified function is kept with an unknown status: it belongs
            // to the inventory either way. Only a request that excludes tests
            // depends on the verdict, so only that one is incomplete.
            let is_test =
                declaration_test_status(analyzer, &unit, &rel_path, !params.include_tests);
            if is_test == Some(true) && !params.include_tests {
                continue;
            }
            by_file
                .entry(file.clone())
                .or_default()
                .push((unit, is_test));
        }
    });
    let workspace_owners = if requested_files.is_none() {
        inventory.refused.sort();
        workspace_refusal_owners(analyzer, &inventory)
    } else {
        HashMap::new()
    };
    let mut refused = Vec::new();
    for entry in inventory.refused {
        let KnownNonIndexedReason::SourceAdmissionRefused { blob_oid, code } = entry.reason()
        else {
            continue;
        };
        let path = entry.path();
        let rel_path = refusal_display_path(path);
        let report_gap = || {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                format!("source-admission refused file {path:?} has no unique workspace-relative display path; its skip cannot be reported").into(),
            ));
        };
        let Some(file) =
            canonical_requested_file(root, &rel_path).filter(|file| file.rel_path() == path)
        else {
            report_gap();
            continue;
        };
        if !by_file.contains_key(&file) && analyzer.indexed_blob_oid(&file) == Some(*blob_oid) {
            if let Some(requested) = &requested_files {
                if !requested.contains(&file) {
                    continue;
                }
            } else if workspace_owners.get(&rel_path).and_then(Option::as_deref) != Some(path) {
                report_gap();
                continue;
            }
            let code = match code {
                SourceAdmissionRefusalCode::Binary => "binary",
                SourceAdmissionRefusalCode::ProofRejected => "proof_rejected",
                SourceAdmissionRefusalCode::StructuralLine => "structural_line",
                SourceAdmissionRefusalCode::Budget => "budget",
            };
            refused.push(SkippedFunctionSourceFile {
                rel_path,
                reason: format!("source_admission_refused: {code}"),
            });
        }
    }
    let mut files: Vec<_> = by_file.into_iter().collect();
    files.sort_by(|(left, _), (right, _)| left.rel_path().cmp(right.rel_path()));
    let mut result = ListFunctionSourcesResult::default();
    for (file, units) in files {
        let rel_path = path_utils::rel_path_string(&file);
        let Some(text) = analyzer.indexed_source(&file) else {
            result
                .summary
                .skipped_files
                .push(SkippedFunctionSourceFile {
                    rel_path,
                    reason: "no indexed source".into(),
                });
            continue;
        };
        let Some(oid) = analyzer.indexed_blob_oid(&file) else {
            result
                .summary
                .skipped_files
                .push(SkippedFunctionSourceFile {
                    rel_path,
                    reason: "no blob OID".into(),
                });
            continue;
        };
        let before = result.records.len();
        let language = Language::from_path(file.rel_path());
        for (unit, is_test) in units {
            let signature = analyzer
                .signatures(&unit)
                .first()
                .map(ToString::to_string)
                .or_else(|| unit.signature().map(str::to_owned))
                .unwrap_or_default();
            for (range, body_normalized_token_count) in
                analyzer.ranges_with_body_normalized_token_counts(&unit)
            {
                let comment_start = expanded_comment_start(language, &text, range.start_byte);
                let source = text
                    .get(comment_start..range.end_byte)
                    .expect("declaration range must address indexed source")
                    .to_owned();
                result.records.push(FunctionSource {
                    declaration_id: unit.declaration_id().as_str().to_owned(),
                    site_id: unit
                        .declaration_site_id(range.start_byte, range.end_byte)
                        .as_str()
                        .to_owned(),
                    fq_name: unit.fq_name(),
                    name: unit.identifier().to_owned(),
                    kind: unit.kind().display_lowercase().to_owned(),
                    signature: signature.clone(),
                    language: format!("{language:?}").to_lowercase(),
                    rel_path: rel_path.clone(),
                    blob_oid: oid.to_string(),
                    start_line: range.start_line,
                    end_line: range.end_line,
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    is_test,
                    body_normalized_token_count,
                    source,
                });
            }
        }
        if result.records.len() > before {
            result.summary.file_count += 1;
        }
    }
    result.records.sort_by(|left, right| {
        (
            &left.rel_path,
            left.start_byte,
            left.end_byte,
            &left.site_id,
        )
            .cmp(&(
                &right.rel_path,
                right.start_byte,
                right.end_byte,
                &right.site_id,
            ))
    });
    refused.sort_by(|left, right| {
        (&left.rel_path, &left.reason).cmp(&(&right.rel_path, &right.reason))
    });
    let mut skipped_paths: HashSet<String> = result
        .summary
        .skipped_files
        .iter()
        .map(|item| item.rel_path.clone())
        .collect();
    for skipped in refused {
        if skipped_paths.insert(skipped.rel_path.clone()) {
            result.summary.skipped_files.push(skipped);
        }
    }
    result.summary.skipped_files.sort_by(|left, right| {
        (&left.rel_path, &left.reason).cmp(&(&right.rel_path, &right.reason))
    });
    result.incomplete = incomplete();
    result.summary.record_count = result.records.len();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::{AnalyzerConfig, inline_project::InlineTestProject};
    use git2::{ObjectType, Oid};

    #[test]
    fn function_sources_reports_go_body_counts_and_other_languages_null() {
        let project = InlineTestProject::new()
            .file("sample.go", "package sample\nfunc empty() {}\nfunc work(x int) int { return x + 1 }\nfunc external(x int) int\n")
            .file("sample.py", "def f():\n    return 1\n")
            .file("sample.rs", "fn rust_function() { let _x = 1; }\n")
            .file("sample.js", "function js_function() { return 1; }\n")
            .file("sample.ts", "function ts_function(): number { return 1; }\n")
            .file("sample.rb", "def ruby_function()\n  1\nend\n")
            .file("sample.c", "int c_function() { return 1; }\n")
            .file("sample.cpp", "int cpp_function() { return 1; }\n")
            .file("Sample.cs", "class Sample { int CsFunction() => 1; }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        let find = |name: &str| {
            result
                .records
                .iter()
                .find(|record| record.name == name)
                .unwrap()
        };
        assert_eq!(find("empty").body_normalized_token_count, Some(0));
        assert!(
            find("work")
                .body_normalized_token_count
                .is_some_and(|count| count > 0)
        );
        assert_eq!(find("external").body_normalized_token_count, None);
        for name in ["f", "js_function", "ts_function"] {
            assert!(find(name).body_normalized_token_count.is_some());
        }
        assert_eq!(find("ruby_function").body_normalized_token_count, None);
        assert!(find("rust_function").body_normalized_token_count.is_some());
        for name in ["c_function", "cpp_function", "CsFunction"] {
            assert!(find(name).body_normalized_token_count.is_some(), "{name}");
        }
        let payload = serde_json::to_value(find("external")).unwrap();
        assert!(
            payload
                .get("body_normalized_token_count")
                .unwrap()
                .is_null()
        );
    }

    #[test]
    fn function_sources_go_body_counts_survive_reopen_and_update() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let project = InlineTestProject::new()
            .file("go.mod", "module example.com/body\n\ngo 1.22\n")
            .file(
                "sample.go",
                "package body\nfunc f(x int) int { return g(x, 1) }\n",
            )
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("analyzer.db");
        let build = || {
            let project = project.project_dyn();
            let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
            let context = store_context_from_store(
                project.as_ref(),
                crate::engine_tests::shared_store_for_test(store),
                false,
            );
            TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                project,
                GoAdapter::default(),
                AnalyzerConfig::default(),
                context,
                None,
            )
            .unwrap()
        };
        let read = |analyzer: &TreeSitterAnalyzer<GoAdapter>| {
            let result = list_function_sources(analyzer, ListFunctionSourcesParams::default());
            result
                .records
                .iter()
                .find(|record| record.name == "f")
                .unwrap()
                .body_normalized_token_count
                .unwrap()
        };
        let analyzer = build();
        let before = read(&analyzer);
        assert!(before > 0);
        drop(analyzer);
        let analyzer = build();
        analyzer.reset_prepared_syntax_parse_counts_for_test();
        assert_eq!(read(&analyzer), before);
        let file = project.file("sample.go");
        assert_eq!(analyzer.prepared_syntax_parse_count_for_test(&file), 0);
        drop(analyzer);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let old_generation: i64 = conn
            .query_row(
                "SELECT generation FROM analysis_epochs WHERE lang='go'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(conn.execute("UPDATE unit_ranges SET body_normalized_token_count=body_normalized_token_count + 100 WHERE body_normalized_token_count IS NOT NULL", []).unwrap() > 0);
        assert_eq!(
            conn.execute(
                "UPDATE analysis_epochs SET epoch='old-go-body-count-epoch' WHERE lang='go'",
                []
            )
            .unwrap(),
            1
        );
        drop(conn);
        let analyzer = build();
        assert_eq!(read(&analyzer), before);
        drop(analyzer);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let new_generation: i64 = conn
            .query_row(
                "SELECT generation FROM analysis_epochs WHERE lang='go'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(old_generation, new_generation);
        drop(conn);
        let analyzer = build();
        file.write(
            "package body\nfunc f(longName int) int {\n // comment\n return g(longName, 1234)\n}\n",
        )
        .unwrap();
        let updated = analyzer.update(&BTreeSet::from([file]));
        assert_eq!(read(&updated), before);
        drop(updated);
        assert_eq!(read(&build()), before);
    }

    #[test]
    fn function_sources_python_jsts_reopen_backfill_and_update() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            LanguageAdapter, store_context_from_store,
        };
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::{collections::BTreeSet, sync::Arc};
        fn check<A: LanguageAdapter + Clone>(
            name: &str,
            lang: &str,
            before_source: &str,
            after_source: &str,
            adapter: impl Fn(&brokk_bifrost_core::analyzer::ProjectFile) -> A,
        ) {
            let project = InlineTestProject::new().file(name, before_source).build();
            let file = project.file(name);
            let database = tempfile::tempdir().unwrap();
            let db = database.path().join("cache.db");
            let build = || {
                let project = project.project_dyn();
                let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
                let context = store_context_from_store(
                    project.as_ref(),
                    crate::engine_tests::shared_store_for_test(store),
                    false,
                );
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    adapter(&file),
                    AnalyzerConfig::default(),
                    context,
                    None,
                )
                .unwrap()
            };
            let read = |analyzer: &TreeSitterAnalyzer<A>| {
                list_function_sources(analyzer, ListFunctionSourcesParams::default())
                    .records
                    .into_iter()
                    .find(|r| r.name == "f")
                    .unwrap()
                    .body_normalized_token_count
                    .unwrap()
            };
            let analyzer = build();
            let count = read(&analyzer);
            assert!(count > 0);
            drop(analyzer);
            let analyzer = build();
            analyzer.reset_prepared_syntax_parse_counts_for_test();
            assert_eq!(read(&analyzer), count);
            assert_eq!(analyzer.prepared_syntax_parse_count_for_test(&file), 0);
            drop(analyzer);
            let conn = rusqlite::Connection::open(&db).unwrap();
            let generation: i64 = conn
                .query_row(
                    "SELECT generation FROM analysis_epochs WHERE lang=?1",
                    [lang],
                    |row| row.get(0),
                )
                .unwrap_or_else(|error| panic!("epoch {lang}: {error}"));
            assert!(conn.execute("UPDATE unit_ranges SET body_normalized_token_count=NULL WHERE body_normalized_token_count IS NOT NULL", []).unwrap() > 0);
            assert_eq!(
                conn.execute(
                    "UPDATE analysis_epochs SET epoch='old-body-count' WHERE lang=?1",
                    [lang]
                )
                .unwrap(),
                1
            );
            drop(conn);
            let analyzer = build();
            assert_eq!(read(&analyzer), count);
            drop(analyzer);
            let conn = rusqlite::Connection::open(&db).unwrap();
            let current: i64 = conn
                .query_row(
                    "SELECT generation FROM analysis_epochs WHERE lang=?1",
                    [lang],
                    |row| row.get(0),
                )
                .unwrap_or_else(|error| panic!("epoch {lang}: {error}"));
            assert_ne!(generation, current);
            drop(conn);
            let analyzer = build();
            file.write(after_source).unwrap();
            let updated = analyzer.update(&BTreeSet::from([file.clone()]));
            assert_eq!(read(&updated), count);
        }
        check(
            "sample.py",
            "python",
            "def f(x):\n    return x + 1\n",
            "def f(long_name):\n    # comment\n    return long_name + 123\n",
            |file| {
                brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter::for_test_file(file)
            },
        );
        check(
            "sample.js",
            "javascript",
            "function f(x) { return x + 1; }\n",
            "function f(longName) {\n  // comment\n  return longName + 123\n}\n",
            |_| brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter,
        );
        check(
            "sample.ts",
            "typescript:ts",
            "function f(x: number) { return x + 1; }\n",
            "function f(longName: number) {\n  // comment\n  return longName + 123\n}\n",
            |_| brokk_bifrost_js_ts_analysis::analyzer::typescript::TypescriptAdapter,
        );
    }

    /// Master's workspace inventory, captured as a typed answer.
    fn full_inventory(
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<FileDeclarationsInventory>
    {
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_lookup_answer(analyzer, || {
            brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome::Found(
                FileDeclarationsInventory {
                    units: analyzer.all_declarations().collect(),
                    refused: analyzer
                        .known_refused_sources()
                        .into_iter()
                        .map(|(_, entry)| entry)
                        .collect(),
                },
            )
        })
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21944: an alternate header inventory was omitted from the partial-read witness"
    )]
    fn alternate_header_partial_inventory_marks_selected_batch_incomplete() {
        let header =
            "struct Outer { struct Inner { int value; } member; };\nint header_function(void);\n";
        let project = InlineTestProject::new()
            .file("common.h", header)
            .file(
                "one.c",
                "#include \"common.h\"\nint one(void) { return 1; }\n",
            )
            .file(
                "two.cpp",
                "#include \"common.h\"\nint two() { return 2; }\n",
            )
            .file("clean.cpp", "int clean() { return 3; }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let oid = Oid::hash_object(ObjectType::Blob, header.as_bytes())
            .unwrap()
            .to_string();
        store.conn.execute(move |conn| {
            let changed = conn.execute("UPDATE blob_meta SET parse_completeness='partial' WHERE blob_id IN (SELECT id FROM blobs WHERE blob_oid=?1 AND lang='cpp:c')", [&oid])?;
            assert_eq!(changed, 1, "the C header reading must be published");
            let normal: String = conn.query_row("SELECT m.parse_completeness FROM blob_meta m JOIN blobs b ON b.id=m.blob_id WHERE b.blob_oid=?1 AND b.lang='cpp'", [&oid], |row| row.get(0))?;
            assert_eq!(normal, "complete");
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        let result = list_function_sources(
            analyzer,
            ListFunctionSourcesParams {
                paths: Some(vec!["common.h".into()]),
                include_tests: true,
            },
        );
        assert!(!result.incomplete.is_empty(), "{result:?}");
        let healthy = list_function_sources(
            analyzer,
            ListFunctionSourcesParams {
                paths: Some(vec!["clean.cpp".into()]),
                include_tests: true,
            },
        );
        assert!(healthy.incomplete.is_empty(), "{healthy:?}");
        assert!(!healthy.records.is_empty(), "{healthy:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13007: listing one file's function sources enumerated every workspace declaration"
    )]
    fn one_file_listing_through_multi_analyzer_reads_only_that_file() {
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;
        let mut hydrated = Vec::new();
        for unrelated in [1, 32] {
            let mut builder = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file(
                    "src/lib.rs",
                    "pub fn target() {}\npub fn helper() -> u32 { 1 }\n",
                )
                .file("tool.py", "def tool():\n    pass\n")
                .file("Model.java", "class Model { void work() {} }\n");
            for n in 0..unrelated {
                builder = builder.file(
                    format!("src/bin/other{n}.rs"),
                    format!("pub fn unrelated{n}() {{}}\nfn main() {{ unrelated{n}(); }}\n"),
                );
            }
            let project = builder.build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::prepare_rust_resolution(&workspace);
            // The MCP tool calls list_function_sources on this same analyzer.
            let analyzer = workspace.analyzer();
            let WorkspaceAnalyzer::Multi(multi) = &workspace else {
                panic!("multi-language workspace expected");
            };
            assert!(
                [Language::Rust, Language::Python, Language::Java]
                    .iter()
                    .all(|language| multi.delegates().contains_key(language)),
                "{:?}",
                multi.delegates().keys().collect::<Vec<_>>()
            );
            let rust = multi.delegates()[&Language::Rust].analyzer();
            let rust = (rust as &dyn std::any::Any)
                .downcast_ref::<RustAnalyzer>()
                .expect("Rust delegate");
            let store = &rust.inner.store_context.store;
            analyzer
                .test_hooks()
                .reset_full_declaration_scan_count_for_test();
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .take_mounted_declarations_hydrated_for_test();
            let result = list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec!["src/lib.rs".into()]),
                    include_tests: true,
                },
            );
            assert!(result.incomplete.is_empty(), "{result:?}");
            let mut names = result
                .records
                .iter()
                .map(|record| record.name.as_str())
                .collect::<Vec<_>>();
            names.sort();
            assert_eq!(names, ["helper", "target"]);
            // The CodeUnitIndex default filters all_declarations(), which runs the
            // full mounted-declaration scan of every delegate it reaches.
            assert_eq!(
                analyzer.test_hooks().full_declaration_scan_count_for_test(),
                0,
                "a delegate fell back to the all_declarations filter"
            );
            hydrated.push(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .take_mounted_declarations_hydrated_for_test(),
            );
        }
        // Per-file SQL ran, and it hydrated only the requested file's rows.
        assert!(hydrated[0] > 0, "{hydrated:?}");
        assert!(hydrated[0] <= 2, "{hydrated:?}");
        assert_eq!(hydrated[0], hydrated[1], "{hydrated:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21537+#21632: refused files lost inventory records or workspace skips"
    )]
    fn refused_function_sources_are_reported_per_file() {
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let minified = (0..900)
            .map(|n| format!("function f{n}(a,b){{return a*{n}+b}}"))
            .collect::<Vec<_>>()
            .join(";");
        let project = InlineTestProject::new()
            .file("a.js", "export function alpha(x) { return x + 1; }\n")
            .file("dist/b-min.js", &minified)
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
        let request = |analyzer: &TreeSitterAnalyzer<JavascriptAdapter>,
                       paths: Option<Vec<&str>>| {
            list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: paths.map(|p| p.into_iter().map(str::to_owned).collect()),
                    include_tests: true,
                },
            )
        };
        for (paths, records, skips, incomplete) in [
            (Some(vec!["a.js"]), 1, 0, false),
            (Some(vec!["dist/b-min.js"]), 0, 1, false),
            (Some(vec!["a.js", "dist/b-min.js"]), 1, 1, false),
            (None, 1, 1, false),
            (
                Some(vec!["a.js", "dist/b-min.js", "missing.js"]),
                1,
                1,
                true,
            ),
        ] {
            let result = request(&analyzer, paths);
            assert_eq!(result.records.len(), records, "{result:?}");
            assert_eq!(result.summary.skipped_files.len(), skips, "{result:?}");
            assert_eq!(!result.incomplete.is_empty(), incomplete, "{result:?}");
            if skips != 0 {
                assert_eq!(result.summary.skipped_files[0].rel_path, "dist/b-min.js");
                assert_eq!(
                    result.summary.skipped_files[0].reason,
                    "source_admission_refused: structural_line"
                );
            }
        }
        let file = project.file("dist/b-min.js");
        file.write("export function recovered() {}\n").unwrap();
        let updated = analyzer.update(&BTreeSet::from([file]));
        let result = request(&updated, Some(vec!["a.js", "dist/b-min.js"]));
        assert_eq!(result.records.len(), 2, "{result:?}");
        assert!(result.summary.skipped_files.is_empty(), "{result:?}");
        let file = project.file("a.js");
        file.write(&minified).unwrap();
        let updated = updated.update(&BTreeSet::from([file]));
        let result = request(&updated, Some(vec!["a.js", "dist/b-min.js"]));
        assert_eq!(result.records.len(), 1, "{result:?}");
        assert_eq!(result.summary.skipped_files[0].rel_path, "a.js");
        updated
            .relational_workspace_snapshots
            .store(Arc::new(Default::default()));
        assert!(
            updated
                .declarations_for_files_answer(&[project.file("a.js")])
                .into_inventory_result()
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21537: selected refusal must survive reopen and reject missing or corrupt evidence"
    )]
    fn refused_function_sources_reopen_and_fail_closed() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        use brokk_bifrost_store::analyzer::store::{AnalyzerStore, liveness::LivePathEntry};
        use std::sync::Arc;

        let minified = (0..900)
            .map(|n| format!("function f{n}(a,b){{return a*{n}+b}}"))
            .collect::<Vec<_>>()
            .join(";");
        let project = InlineTestProject::new()
            .file("a.js", "export function alpha(x) { return x + 1; }\n")
            .file("dist/b-min.js", &minified)
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("analyzer.db");
        let build = || {
            let project = project.project_dyn();
            let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
            let shared = crate::engine_tests::shared_store_for_test(store);
            let context = store_context_from_store(project.as_ref(), shared, false);
            TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                project,
                JavascriptAdapter,
                AnalyzerConfig::default(),
                context,
                None,
            )
            .unwrap()
        };
        let check = |analyzer: &TreeSitterAnalyzer<JavascriptAdapter>| {
            for (paths, records, skips, incomplete) in [
                (Some(vec!["a.js"]), 1, 0, false),
                (Some(vec!["dist/b-min.js"]), 0, 1, false),
                (Some(vec!["a.js", "dist/b-min.js"]), 1, 1, false),
                (None, 1, 1, false),
                (
                    Some(vec!["a.js", "dist/b-min.js", "missing.js"]),
                    1,
                    1,
                    true,
                ),
            ] {
                let result = list_function_sources(
                    analyzer,
                    ListFunctionSourcesParams {
                        paths: paths.map(|paths| paths.into_iter().map(str::to_owned).collect()),
                        include_tests: true,
                    },
                );
                assert_eq!(result.records.len(), records, "{result:?}");
                assert_eq!(result.summary.skipped_files.len(), skips, "{result:?}");
                assert_eq!(!result.incomplete.is_empty(), incomplete, "{result:?}");
                if skips != 0 {
                    assert_eq!(result.summary.skipped_files[0].rel_path, "dist/b-min.js");
                    assert_eq!(
                        result.summary.skipped_files[0].reason,
                        "source_admission_refused: structural_line"
                    );
                }
            }
        };
        let analyzer = build();
        check(&analyzer);
        drop(analyzer);
        let analyzer = build();
        check(&analyzer);
        let refused = project.file("dist/b-min.js");
        let different = Oid::hash_object(ObjectType::Blob, b"different source").unwrap();
        analyzer
            .store_context
            .live_paths
            .refresh([LivePathEntry::overlay(refused.clone(), different)]);
        assert!(
            analyzer
                .declarations_for_files_answer(std::slice::from_ref(&refused))
                .into_inventory_result()
                .is_err()
        );
        drop(analyzer);
        let mut analyzer = build();
        let missing = project.file("unpublished.js");
        let oid = Oid::hash_object(ObjectType::Blob, b"function healthy() {}\n").unwrap();
        analyzer
            .store_context
            .live_paths
            .refresh([LivePathEntry::overlay(missing.clone(), oid)]);
        analyzer.indexed_live_snapshot = analyzer.store_context.live_paths.snapshot();
        assert!(
            analyzer
                .declarations_for_files_answer(&[missing])
                .into_inventory_result()
                .is_err()
        );
        drop(analyzer);
        let analyzer = build();
        let conn = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(conn.execute("UPDATE workspace_source_refusals SET reason = jsonb('{\"code\":\"invalid\"}') WHERE rel_path = 'dist/b-min.js' AND valid_until IS NULL", []).unwrap(), 1);
        drop(conn);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(
            analyzer
                .declarations_for_files_answer(&[refused])
                .into_inventory_result()
                .is_err()
        );
        assert!(scope.store_error().is_some_and(|error| error.is_corrupt()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21537: unrelated corrupt refusal row must not fail selected function_sources batch (r2 review 8d44377d/a531e940)"
    )]
    fn unrelated_corrupt_refusal_does_not_block_selected_sources() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::Arc;
        let minified = (0..900)
            .map(|n| format!("function f{n}(a,b){{return a*{n}+b}}"))
            .collect::<Vec<_>>()
            .join(";");
        let project = InlineTestProject::new()
            .file("a.js", "export function alpha(x) { return x + 1; }\n")
            .file("dist/b-min.js", &minified)
            .file("dist/other-min.js", &minified)
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("analyzer.db");
        let project_dyn = project.project_dyn();
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let shared = crate::engine_tests::shared_store_for_test(store);
        let context = store_context_from_store(project_dyn.as_ref(), shared, false);
        let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
            project_dyn,
            JavascriptAdapter,
            AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        assert_eq!(conn.execute("UPDATE workspace_source_refusals SET reason=jsonb('{\"code\":\"invalid\"}') WHERE rel_path='dist/other-min.js' AND valid_until IS NULL", []).unwrap(), 1);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let result = list_function_sources(
            &analyzer,
            ListFunctionSourcesParams {
                paths: Some(vec!["a.js".into(), "dist/b-min.js".into()]),
                include_tests: true,
            },
        );
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
        assert!(result.incomplete.is_empty(), "{result:?}");
        assert_eq!(result.records.len(), 1, "{result:?}");
        assert_eq!(result.records[0].name, "alpha");
        assert_eq!(result.summary.skipped_files.len(), 1, "{result:?}");
        assert_eq!(result.summary.skipped_files[0].rel_path, "dist/b-min.js");
        assert_eq!(
            result.summary.skipped_files[0].reason,
            "source_admission_refused: structural_line"
        );
        assert_eq!(conn.execute("UPDATE workspace_source_refusals SET reason=jsonb('{\"code\":\"invalid\"}') WHERE rel_path='dist/b-min.js' AND valid_until IS NULL", []).unwrap(), 1);
        assert!(
            analyzer
                .declarations_for_files_answer(&[project.file("dist/b-min.js")])
                .into_inventory_result()
                .is_err()
        );
        assert!(scope.store_error().is_some_and(|error| error.is_corrupt()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21537: C++ declarations_for_files_answer must fail closed when a macro-field dependency header was refused admission (r1 review c7690b75)"
    )]
    fn refused_macro_dependency_makes_owner_incomplete() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome;
        use brokk_bifrost_cpp_analysis::analyzer::cpp::CppAnalyzer;
        let donor = format!("#define FIELDS int member;\nint {};\n", "x".repeat(20_000));
        let project = InlineTestProject::new()
            .file("donor.h", &donor)
            .file(
                "owner.cpp",
                "#include \"donor.h\"\nstruct Owner { FIELDS };\nvoid work() {}\n",
            )
            .build();
        let analyzer = CppAnalyzer::new(project.project_dyn());
        let owner = analyzer.declarations_for_files_answer(&[project.file("owner.cpp")]);
        assert!(matches!(owner, LookupOutcome::Incomplete(_)), "{owner:?}");
        let params = |path: &str| ListFunctionSourcesParams {
            paths: Some(vec![path.into()]),
            include_tests: true,
        };
        let result = list_function_sources(&analyzer, params("owner.cpp"));
        assert!(!result.incomplete.is_empty(), "{result:?}");
        let donor = analyzer
            .declarations_for_files_answer(&[project.file("donor.h")])
            .into_inventory_result()
            .unwrap();
        assert!(donor.units.is_empty(), "{donor:?}");
        assert_eq!(donor.refused.len(), 1, "{donor:?}");
        assert_eq!(donor.refused[0].path(), std::path::Path::new("donor.h"));
        let result = list_function_sources(&analyzer, params("donor.h"));
        assert!(result.incomplete.is_empty(), "{result:?}");
        assert_eq!(result.summary.skipped_files[0].rel_path, "donor.h");
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21537: refusal paths must retain native identity across rendered path collisions"
    )]
    fn refused_backslash_path_does_not_alias_requested_path() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        let bundle = format!("function {}() {{}}", "x".repeat(20_000));
        let project = InlineTestProject::new()
            .file("src/bundle.js", "function healthy() {}\n")
            .file(r"src\bundle.js", &bundle)
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
        let params = || ListFunctionSourcesParams {
            paths: Some(vec!["src/bundle.js".into()]),
            include_tests: true,
        };
        let reference = list_function_sources_with_selection(&analyzer, params(), |_| {
            full_inventory(&analyzer)
        });
        assert!(reference.summary.skipped_files.is_empty(), "{reference:?}");
        assert!(
            reference
                .records
                .iter()
                .any(|record| record.name == "healthy"),
            "{reference:?}"
        );
        let result = list_function_sources(&analyzer, params());
        assert!(result.incomplete.is_empty(), "{result:?}");
        assert!(result.summary.skipped_files.is_empty(), "{result:?}");
        let workspace = list_function_sources(
            &analyzer,
            ListFunctionSourcesParams {
                paths: None,
                include_tests: true,
            },
        );
        assert!(workspace.summary.skipped_files.is_empty(), "{workspace:?}");
        assert!(
            workspace
                .records
                .iter()
                .any(|record| record.name == "healthy"),
            "{workspace:?}"
        );
        assert!(!workspace.incomplete.is_empty(), "{workspace:?}");
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21632: a refused backslash name silently vanished from explicit requests"
    )]
    fn refused_literal_request_is_incomplete() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        let bundle = format!("function {}() {{}}", "x".repeat(20_000));
        let project = InlineTestProject::new()
            .file(r"src\bundle.js", &bundle)
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
        for path in ["src/bundle.js", r"src\bundle.js"] {
            let result = list_function_sources(
                &analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec![path.into()]),
                    include_tests: true,
                },
            );

            assert!(
                result.summary.skipped_files.is_empty() && result.records.is_empty(),
                "{result:?}"
            );
            assert!(
                result
                    .incomplete
                    .iter()
                    .any(|gap| gap.detail.as_ref().is_some_and(
                        |detail| detail.contains(path) || detail.contains(&format!("{path:?}"))
                    )),
                "{path:?}: {result:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21632: ambiguous workspace refusals silently disappeared from function inventories"
    )]
    fn refused_ambiguous_workspace_paths_are_incomplete() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        let bundle = format!("function {}() {{}}", "x".repeat(20_000));
        let callable = "function ok() {}\n";
        let empty = "const x = 1;\n";
        for (healthy, source, refused) in [
            ("src/bundle.js", callable, r"src\bundle.js"),
            ("src/bundle.js", empty, r"src\bundle.js"),
            (r"src\bundle.js", empty, "src/bundle.js"),
            ("empty.js", empty, r"\evil.js"),
        ] {
            let project = InlineTestProject::new()
                .file("a.js", "function healthy() {}\n")
                .file("other.js", &bundle)
                .file(healthy, source)
                .file(refused, &bundle)
                .build();
            let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
            let result = list_function_sources(
                &analyzer,
                ListFunctionSourcesParams {
                    paths: None,
                    include_tests: true,
                },
            );
            assert!(
                result.records.iter().any(|r| r.name == "healthy"),
                "{result:?}"
            );
            assert_eq!(
                result.records.iter().any(|r| r.name == "ok"),
                source == callable,
                "{result:?}"
            );
            let literal = if refused == "src/bundle.js" {
                healthy
            } else {
                refused
            };
            assert!(
                result.incomplete.iter().any(|gap| gap
                    .detail
                    .as_ref()
                    .is_some_and(|detail| detail.contains(&format!("{literal:?}")))),
                "{refused:?}: {result:?}"
            );
            assert_eq!(result.summary.skipped_files.len(), 1, "{result:?}");
            assert_eq!(result.summary.skipped_files[0].rel_path, "other.js");
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: rejected Unix path twins cannot replace or retire the indexed sibling"
    )]
    fn issue_20816_live_path_twins_survive_updates() {
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        use std::collections::BTreeSet;

        let project = InlineTestProject::new()
            .file("a/b.js", "function healthy() {}\n")
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
        let good = project.file("a/b.js");
        let bad = project.file(r"a\b.js");
        let oid = analyzer.indexed_blob_oid(&good).unwrap();
        bad.write("function different() {}\n").unwrap();
        let updated = analyzer.update(&BTreeSet::from([bad.clone()]));
        assert_eq!(updated.indexed_blob_oid(&good), Some(oid));
        assert_eq!(updated.indexed_blob_oid(&bad), None);
        assert!(!updated.indexed_source_files().complete);
        std::fs::remove_file(bad.abs_path()).unwrap();
        let restored = updated.update(&BTreeSet::from([bad.clone()]));
        assert_eq!(restored.indexed_blob_oid(&good), Some(oid));
        assert!(restored.indexed_source_files().complete);
        let result = list_function_sources(
            &restored,
            ListFunctionSourcesParams {
                paths: Some(vec!["a/b.js".into()]),
                include_tests: true,
            },
        );
        assert!(
            result.records.iter().any(|record| record.name == "healthy"),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: Python slash and backslash twins keep separate live identities"
    )]
    fn issue_20816_python_twins_and_reverse_order() {
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
        use std::collections::BTreeSet;
        let project = InlineTestProject::new()
            .file(r"a\b.py", "def wrong(): pass\n")
            .file("a/__init__.py", "")
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), PythonAdapter::default());
        let bad = project.file(r"a\b.py");
        let good = project.file("a/b.py");
        assert!(analyzer.indexed_blob_oid(&bad).is_none());
        good.write("def healthy(): pass\n").unwrap();
        let updated = analyzer.update(&BTreeSet::from([good.clone()]));
        let oid = updated.indexed_blob_oid(&good).unwrap();
        assert!(updated.indexed_blob_oid(&bad).is_none());
        let cold = TreeSitterAnalyzer::new(project.project_dyn(), PythonAdapter::default());
        assert_eq!(cold.indexed_blob_oid(&good), Some(oid));
        assert!(cold.indexed_blob_oid(&bad).is_none());
        let result = list_function_sources(
            &updated,
            ListFunctionSourcesParams {
                paths: Some(vec!["a/b.py".into()]),
                include_tests: true,
            },
        );
        assert!(
            result
                .records
                .iter()
                .any(|record| record.name == "healthy" && record.fq_name.contains("a.b")),
            "{result:?}"
        );
        std::fs::remove_file(bad.abs_path()).unwrap();
        let restored = updated.update(&BTreeSet::from([bad]));
        assert_eq!(restored.indexed_blob_oid(&good), Some(oid));
        let result = list_function_sources(
            &restored,
            ListFunctionSourcesParams {
                paths: Some(vec!["a/b.py".into()]),
                include_tests: true,
            },
        );
        assert!(
            result
                .records
                .iter()
                .any(|record| record.name == "healthy" && record.fq_name.contains("a.b")),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: C and C++ header twins cannot alias the selected header"
    )]
    fn issue_20816_cpp_header_twins() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_cpp_analysis::analyzer::cpp::CppAnalyzer;
        let project = InlineTestProject::new()
            .file("inc/h.h", "int healthy(void);\n")
            .file(r"inc\h.h", "int wrong(void);\n")
            .file(
                "use.c",
                "#include \"inc/h.h\"\nint c(void) { return healthy(); }\n",
            )
            .file(
                "use.cpp",
                "#include \"inc/h.h\"\nint cpp() { return healthy(); }\n",
            )
            .build();
        let analyzer = CppAnalyzer::new(project.project_dyn());
        for path in ["use.c", "use.cpp"] {
            assert!(
                analyzer.indexed_blob_oid(&project.file(path)).is_some(),
                "{path}"
            );
        }
        let snapshots = analyzer.selected_workspace_snapshots_for_reads().unwrap();
        for language in ["cpp", "cpp:c"] {
            assert!(snapshots.contains_key(language), "{snapshots:?}");
        }
        let inventory = analyzer.source_file_inventory();
        assert!(!inventory.complete, "{inventory:?}");
        assert!(
            inventory
                .rows
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new("inc/h.h")),
            "{inventory:?}"
        );
        assert!(
            !inventory
                .rows
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new(r"inc\h.h")),
            "{inventory:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: configuration twins do not overwrite selected package inputs"
    )]
    fn issue_20816_configuration_twins() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::Arc;
        let config = "[tool.setuptools.packages.find]\nwhere = ['src']\n";
        let project = InlineTestProject::new()
            .file("dir/pyproject.toml", config)
            .file(r"dir\pyproject.toml", "[bad\n")
            .file("dir/src/a.py", "def healthy(): pass\n")
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("cache.db");
        let selected = project.project_dyn();
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let context = store_context_from_store(
            selected.as_ref(),
            crate::engine_tests::shared_store_for_test(store),
            false,
        );
        let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
            selected,
            PythonAdapter::default(),
            AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        let result = list_function_sources(
            &analyzer,
            ListFunctionSourcesParams {
                paths: Some(vec!["dir/src/a.py".into()]),
                include_tests: true,
            },
        );
        assert!(
            result.records.iter().any(|record| record.name == "healthy"),
            "{result:?}"
        );
        let conn = rusqlite::Connection::open(&db).unwrap();
        let mut statement = conn.prepare("SELECT blob_oid FROM workspace_file_versions WHERE lang='python' AND input_kind='configuration' AND rel_path='dir/pyproject.toml' AND valid_until IS NULL").unwrap();
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let expected = git2::Oid::hash_object(git2::ObjectType::Blob, config.as_bytes())
            .unwrap()
            .to_string();
        assert_eq!(rows, vec![expected]);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: non-UTF-8 live paths do not alias a portable key"
    )]
    fn issue_20816_non_utf8_live_path() {
        use std::os::unix::ffi::OsStringExt;
        let name = std::ffi::OsString::from_vec(b"bad\xff.js".to_vec());
        let probe = tempfile::tempdir().unwrap();
        match std::fs::write(probe.path().join(&name), "") {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => return,
            Err(error) => panic!("{error:?}"),
        }
        let project = InlineTestProject::new()
            .file(
                std::path::PathBuf::from(name.clone()),
                "function bad() {}\n",
            )
            .file("good.js", "function good() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let inventory = workspace.analyzer().source_file_inventory();
        assert!(!inventory.complete, "{inventory:?}");
        assert!(
            !inventory
                .rows
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new(&name))
        );
        assert!(
            inventory
                .rows
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new("good.js"))
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: non-exact Python twins cannot overwrite or close a persisted module anchor"
    )]
    fn issue_20816_persisted_python_twins_keep_anchor() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::{collections::BTreeSet, sync::Arc};

        let project = InlineTestProject::new()
            .file("a/__init__.py", "")
            .file("a/b.py", "def healthy(): pass\n")
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("cache.db");
        let build = || {
            let project = project.project_dyn();
            let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
            let context = store_context_from_store(
                project.as_ref(),
                crate::engine_tests::shared_store_for_test(store),
                false,
            );
            TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                project,
                PythonAdapter::default(),
                AnalyzerConfig::default(),
                context,
                None,
            )
            .unwrap()
        };
        let good = project.file("a/b.py");
        let bad = project.file(r"a\b.py");
        let trailing = project.file("a\\/b.py");
        let analyzer = build();
        let oid = analyzer.indexed_blob_oid(&good).unwrap();
        let assert_row = || {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let (stored_oid, anchor): (String, String) = conn.query_row(
                "SELECT v.blob_oid, a.package_name FROM workspace_file_versions v JOIN workspace_file_anchor_rows a ON a.file_version_id=v.file_version_id WHERE v.lang='python' AND v.rel_path='a/b.py' AND v.input_kind='source' AND v.valid_until IS NULL AND a.anchor_kind='own_module' AND a.anchor_pop=0", [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert_eq!(stored_oid, oid.to_string());
            assert_eq!(anchor, "a.b");
        };
        assert_row();
        bad.write("def wrong(): pass\n").unwrap();
        trailing.write("def also_wrong(): pass\n").unwrap();
        let updated = analyzer.update(&BTreeSet::from([bad.clone(), trailing.clone()]));
        assert_eq!(updated.indexed_blob_oid(&good), Some(oid));
        assert!(!updated.source_file_inventory().complete);
        assert_row();
        drop(analyzer);
        drop(updated);
        let reopened = build();
        assert_eq!(reopened.indexed_blob_oid(&good), Some(oid));
        assert!(!reopened.source_file_inventory().complete);
        assert_row();
        std::fs::remove_file(bad.abs_path()).unwrap();
        std::fs::remove_file(trailing.abs_path()).unwrap();
        let restored = reopened.update(&BTreeSet::from([bad, trailing]));
        assert_eq!(restored.indexed_blob_oid(&good), Some(oid));
        assert!(restored.source_file_inventory().complete);
        assert_row();
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: reopening closes rows produced for non-exact legacy paths"
    )]
    fn issue_20816_reopen_retires_legacy_polluted_row() {
        use brokk_bifrost_analysis::TreeSitterAnalyzer;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
        use brokk_bifrost_store::analyzer::store::AnalyzerStore;
        use std::sync::Arc;
        let project = InlineTestProject::new()
            .file("healthy.py", "def healthy(): pass\n")
            .file(r"old\polluted.py", "def wrong(): pass\n")
            .build();
        let database = tempfile::tempdir().unwrap();
        let db = database.path().join("cache.db");
        let build = || {
            let project = project.project_dyn();
            let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
            let context = store_context_from_store(
                project.as_ref(),
                crate::engine_tests::shared_store_for_test(store),
                false,
            );
            TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                project,
                PythonAdapter::default(),
                AnalyzerConfig::default(),
                context,
                None,
            )
            .unwrap()
        };
        drop(build());
        let conn = rusqlite::Connection::open(&db).unwrap();
        let inserted = conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from,file_present,decision_digest,assignment_digest) SELECT workspace_id,lang,generation,'old/polluted.py',blob_oid,input_kind,projection_digest,valid_from,file_present,decision_digest,assignment_digest FROM workspace_file_versions WHERE lang='python' AND rel_path='healthy.py' AND input_kind='source' AND valid_until IS NULL", []).unwrap();
        assert_eq!(inserted, 1);
        drop(conn);
        let analyzer = build();
        assert!(!analyzer.source_file_inventory().complete);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let open: i64 = conn.query_row("SELECT count(*) FROM workspace_file_versions WHERE lang='python' AND rel_path='old/polluted.py' AND valid_until IS NULL", [], |row| row.get(0)).unwrap();
        assert_eq!(open, 0);
    }

    #[cfg(unix)]
    #[test]
    fn direct_declarations_reject_absolute_rendered_identity() {
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;

        let project = InlineTestProject::new()
            .file(r"\evil.py", "def broken():\n    pass\n")
            .file("healthy.py", "def healthy():\n    pass\n")
            .build();
        let analyzer = TreeSitterAnalyzer::new(project.project_dyn(), PythonAdapter::default());
        let broken = analyzer
            .declarations_for_files_answer(&[project.file(r"\evil.py")])
            .into_inventory_result();
        assert!(broken.is_err(), "{broken:?}");
        let healthy = analyzer
            .declarations_for_files_answer(&[project.file("healthy.py")])
            .into_inventory_result()
            .unwrap()
            .into_complete_units()
            .unwrap();
        let functions = healthy
            .iter()
            .filter(|unit| unit.is_function())
            .collect::<Vec<_>>();
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].identifier(), "healthy");
    }

    #[cfg(unix)]
    #[test]
    fn colliding_indexed_identities_are_incomplete() {
        use brokk_bifrost_analysis::{CodeUnitIndex, TreeSitterAnalyzer};
        use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAdapter;
        use brokk_bifrost_store::analyzer::store::liveness::{LivePathEntry, LivePathMap};
        let project = InlineTestProject::new()
            .file("src/api.js", "function work() {}\n")
            .file("healthy.js", "function healthy() {}\n")
            .build();
        let mut analyzer = TreeSitterAnalyzer::new(project.project_dyn(), JavascriptAdapter);
        // #20816 refuses the non-exact spelling before it can alias the indexed file.
        let map = LivePathMap::trust_filesystem_generation();
        map.replace_all(analyzer.indexed_live_snapshot.all_paths().map(|file| {
            LivePathEntry::filesystem(
                file.clone(),
                analyzer.indexed_live_snapshot.oid_for_path(file).unwrap(),
            )
        }));
        let alias = project.file("src\\api.js");
        alias.write("function work() {}\n").unwrap();
        map.refresh([LivePathEntry::filesystem(
            alias,
            analyzer
                .indexed_blob_oid(&project.file("src/api.js"))
                .unwrap(),
        )]);
        analyzer.indexed_live_snapshot = map.snapshot();
        assert!(
            map.snapshot()
                .oid_for_path(&project.file("src\\api.js"))
                .is_none()
        );
        for (path, complete) in [("src/api.js", true), ("healthy.js", true)] {
            let result = list_function_sources(
                &analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec![path.into()]),
                    include_tests: true,
                },
            );
            assert_eq!(result.incomplete.is_empty(), complete, "{result:?}");
            if complete {
                assert_eq!(result.records.len(), 1);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rendered_path_corruption_is_scoped_to_requested_key() {
        use std::os::unix::ffi::OsStringExt;
        for (name, requested, coexist) in [
            (std::ffi::OsString::from("src\\api.py"), "src/api.py", false),
            (std::ffi::OsString::from("src\\api.js"), "src/api.js", false),
            (
                std::ffi::OsString::from_vec(b"api\xff.js".to_vec()),
                "api\u{fffd}.js",
                false,
            ),
        ] {
            if name.to_str().is_none() {
                let probe = tempfile::tempdir().unwrap();
                match std::fs::write(probe.path().join(&name), "") {
                    Ok(()) => {}
                    // APFS refuses non-UTF-8 names with EILSEQ (#14088); the
                    // literal-backslash cases still run on such filesystems.
                    Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => continue,
                    Err(error) => panic!("{name:?}: {error:?}"),
                }
            }
            let healthy_path = if requested.ends_with(".py") {
                "healthy.py"
            } else {
                "healthy.js"
            };
            let healthy_source = if requested.ends_with(".py") {
                "def healthy():\n    pass\n"
            } else {
                "function healthy() {}\n"
            };
            let mut fixture = InlineTestProject::new()
                .file(
                    std::path::PathBuf::from(name),
                    if requested.ends_with(".py") {
                        "def broken():\n    pass\n"
                    } else {
                        "function broken() {}\n"
                    },
                )
                .file(healthy_path, healthy_source);
            if coexist {
                fixture = fixture.file(
                    requested,
                    if requested.ends_with(".py") {
                        "def slash():\n    pass\n"
                    } else {
                        "function slash() {}\n"
                    },
                );
            }
            let project = fixture.build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let analyzer = workspace.analyzer();
            let result = list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec![requested.into()]),
                    include_tests: true,
                },
            );
            assert!(!result.incomplete.is_empty(), "{requested}: {result:?}");
            let healthy = list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec![healthy_path.into()]),
                    include_tests: true,
                },
            );
            assert!(healthy.incomplete.is_empty(), "{healthy:?}");
            assert_eq!(healthy.records.len(), 1);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13007: a path-filtered function-source request scanned every declaration"
    )]
    fn filtered_inventory_is_byte_identical_to_full_scan_filter() {
        let project = InlineTestProject::new()
            .file("src/lib.rs", "/// API docs.\npub fn run() { fn nested() {} nested(); }\n#[cfg(test)] mod tests { #[test] fn check() {} }\n")
            .file("Model.java", "class Model { int run(int x) { return x; } int run(String x) { return 0; } }\n")
            .file("pkg/__init__.py", "")
            .file("pkg/api.py", "def run():\n    def nested():\n        pass\n    nested()\n")
            .file("src/module.ts", "import { value } from './provider'; export function run(): number { return value; }\n")
            .file("src/provider.ts", "export const value = 1;\n")
            .file("common.h", "struct Outer { struct Inner { int value; } member; };\nvoid run();\n")
            .file("one.c", "#include \"common.h\"\nvoid run() {}\n")
            .file("two.cpp", "#include \"common.h\"\nvoid other() {}\n")
            .file("methods.cpp", "void work();\nvoid work() {}\n")
            .file("tests/helper.py", "def test_helper():\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&workspace);
        let analyzer = workspace.analyzer();
        project
            .file("Model.java")
            .write("class Changed {}\n")
            .unwrap();
        let absolute = project
            .file("pkg/api.py")
            .abs_path()
            .to_string_lossy()
            .into_owned();
        for include_tests in [true, false] {
            for paths in [
                None,
                Some(vec![]),
                Some(vec!["pkg/api.py"]),
                Some(vec!["common.h", "one.c", "two.cpp"]),
                Some(vec![
                    "src/lib.rs",
                    "src/lib.rs",
                    "Model.java",
                    "methods.cpp",
                    "src/module.ts",
                    "tests/helper.py",
                ]),
                Some(vec!["methods.cpp", "src/lib.rs", "pkg/api.py"]),
                Some(vec!["pkg/api.py", "src/lib.rs", "methods.cpp"]),
            ] {
                let params = || ListFunctionSourcesParams {
                    paths: paths
                        .as_ref()
                        .map(|paths| paths.iter().map(|path| (*path).to_owned()).collect()),
                    include_tests,
                };
                let reference = list_function_sources_with_selection(analyzer, params(), |_| {
                    full_inventory(analyzer)
                });
                let actual = list_function_sources(analyzer, params());
                assert_eq!(
                    serde_json::to_vec(&reference).unwrap(),
                    serde_json::to_vec(&actual).unwrap(),
                    "paths={paths:?}, include_tests={include_tests}: {actual:?}"
                );
            }
            // #13977: an unindexed selector has a typed gap instead of the
            // full-scan filter's clean empty answer. Keep the healthy file.
            let healthy = list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(vec!["pkg/api.py".into()]),
                    include_tests,
                },
            );
            assert!(!healthy.records.is_empty(), "{healthy:?}");
            let invalid = [
                "missing.py",
                "missing.cpp",
                "./pkg/api.py",
                "pkg/../pkg/api.py",
                "src\\lib.rs",
                absolute.as_str(),
            ];
            let partial = list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(
                        std::iter::once("pkg/api.py")
                            .chain(invalid)
                            .map(str::to_owned)
                            .collect(),
                    ),
                    include_tests,
                },
            );
            assert_eq!(
                serde_json::to_value(&partial.records).unwrap(),
                serde_json::to_value(&healthy.records).unwrap(),
                "{partial:?}"
            );
            assert_eq!(partial.incomplete.len(), invalid.len(), "{partial:?}");
            for path in invalid {
                assert!(partial.incomplete.iter().any(|reason| {
                    reason.reason
                        == crate::result_incomplete::ToolResultIncompleteReason::SemanticEvidenceIncomplete
                        && reason.detail.as_deref().is_some_and(|detail| detail.contains(path) || detail.contains(&format!("{path:?}")))
                }), "{partial:?}");
            }
        }
        // Include the synthetic module units and both header readings in the
        // differential, even though function_sources only emits callables.
        let _scope = AnalyzerQueryScope::new(analyzer);
        let files = [
            project.file("pkg/api.py"),
            project.file("src/module.ts"),
            project.file("common.h"),
        ];
        let mut expected = full_inventory(analyzer)
            .into_inventory_result()
            .unwrap()
            .into_complete_units()
            .unwrap()
            .into_iter()
            .filter(|unit| files.contains(unit.source()))
            .collect::<Vec<_>>();
        let mut actual = analyzer
            .declarations_for_files_answer(&files)
            .into_inventory_result()
            .unwrap()
            .into_complete_units()
            .unwrap();
        assert!(
            expected
                .iter()
                .any(|unit| unit.is_module() && unit.source() == &project.file("pkg/api.py")),
            "fixture must include a synthetic module"
        );
        expected.sort();
        actual.sort();
        assert_eq!(expected, actual);
    }

    #[test]
    fn macro_include_dependency_failure_is_incomplete() {
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_cpp_analysis::analyzer::cpp::CppAnalyzer;
        let project = InlineTestProject::new()
            .file("donor.h", "#define FIELDS int member;\n")
            .file(
                "owner.cpp",
                "#include \"donor.h\"\nstruct Owner { FIELDS };\nvoid work() {}\n",
            )
            .file("healthy.cpp", "void healthy() {}\n")
            .build();
        let analyzer = CppAnalyzer::new(project.project_dyn());
        let params = || ListFunctionSourcesParams {
            paths: Some(vec!["owner.cpp".into()]),
            include_tests: true,
        };
        let files = [project.file("owner.cpp")];
        let expected = full_inventory(&analyzer)
            .into_inventory_result()
            .unwrap()
            .into_complete_units()
            .unwrap()
            .into_iter()
            .filter(|unit| files.contains(unit.source()))
            .collect::<Vec<_>>();
        let actual = analyzer
            .declarations_for_files_answer(&files)
            .into_inventory_result()
            .unwrap()
            .into_complete_units()
            .unwrap();
        assert_eq!(
            expected, actual,
            "macro-composed field inventories must be identical"
        );
        let healthy = serde_json::to_vec(&list_function_sources(&analyzer, params())).unwrap();
        for failed in ["owner.cpp", "donor.h", "healthy.cpp"] {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner().store_context.store.as_ref(),
            )
            .inject_declaration_read_failure_for_test(failed);
            let reference = list_function_sources_with_selection(&analyzer, params(), |_| {
                full_inventory(&analyzer)
            });
            assert!(
                !reference.incomplete.is_empty(),
                "full inventory must observe {failed}"
            );
            let actual = list_function_sources(&analyzer, params());
            if failed == "healthy.cpp" {
                assert_eq!(healthy, serde_json::to_vec(&actual).unwrap());
            } else {
                assert_eq!(
                    serde_json::to_vec(&reference).unwrap(),
                    serde_json::to_vec(&actual).unwrap(),
                    "failed={failed}: {actual:?}"
                );
            }
        }
    }

    #[test]
    fn inventory_uses_every_indexed_range_and_raw_blob_identity() {
        let java = "class Methods {\n    /// Integer overload.\n    int run(int x) { return x; }\n    int run(String x) { return x.length(); }\n}\n";
        let rust = "struct Worker;\nimpl Worker { fn first() {} fn second() {} }\n/// Outer docs.\npub fn outer() { fn inner() {} inner(); }\n#[cfg(test)]\nmod tests { #[test] fn inline_test() {} }\n";
        let project = InlineTestProject::new()
            .file("Methods.java", java)
            .file("src/lib.rs", rust)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&workspace);
        let analyzer = workspace.analyzer();
        // Mutating disk after indexing must change neither the text nor its identity.
        project
            .file("Methods.java")
            .write("class Changed {}\n")
            .unwrap();
        let result = list_function_sources(analyzer, ListFunctionSourcesParams::default());
        let expected_ranges: usize = analyzer
            .all_declarations()
            .filter(|unit| !unit.is_synthetic() && unit.is_function())
            .map(|unit| analyzer.ranges(&unit).len())
            .sum();
        assert_eq!(result.records.len(), expected_ranges);
        assert_eq!(result.summary.file_count, 2);
        // Rust block-local functions have native facts but no CodeUnit projection.
        // The public declaration inventory contains the outer function, the
        // inline test, two methods and the two Java overloads.
        assert_eq!(result.summary.record_count, 6, "{result:?}");
        assert!(result.summary.skipped_files.is_empty());
        let overloads: Vec<_> = result
            .records
            .iter()
            .filter(|record| record.name == "run")
            .collect();
        assert_eq!(overloads.len(), 2);
        assert_ne!(overloads[0].site_id, overloads[1].site_id);
        assert!(
            result
                .records
                .iter()
                .any(|record| record.name == "inline_test" && record.is_test == Some(true))
        );
        for record in &result.records {
            let original = if record.rel_path == "Methods.java" {
                java
            } else {
                rust
            };
            assert_eq!(
                record.blob_oid,
                Oid::hash_object(ObjectType::Blob, original.as_bytes())
                    .unwrap()
                    .to_string()
            );
            let expanded = expanded_comment_start(
                Language::from_path(std::path::Path::new(&record.rel_path)),
                original,
                record.start_byte,
            );
            assert_eq!(record.source, original[expanded..record.end_byte]);
        }
        assert_eq!(
            overloads[0].source,
            "    /// Integer overload.\n    int run(int x) { return x; }"
        );
        assert_eq!(
            result
                .records
                .iter()
                .find(|record| record.name == "outer")
                .unwrap()
                .source,
            "/// Outer docs.\npub fn outer() { fn inner() {} inner(); }"
        );
        let filtered = list_function_sources(
            analyzer,
            ListFunctionSourcesParams {
                paths: Some(vec!["src/lib.rs".into()]),
                include_tests: false,
            },
        );
        assert_eq!(filtered.summary.record_count, 3);
        assert!(
            filtered
                .records
                .iter()
                .all(|record| record.is_test == Some(false) && record.rel_path == "src/lib.rs")
        );
        assert!(
            list_function_sources(
                analyzer,
                ListFunctionSourcesParams {
                    paths: Some(Vec::new()),
                    include_tests: true,
                }
            )
            .records
            .is_empty()
        );
        assert!(
            serde_json::from_str::<ListFunctionSourcesParams>("{}")
                .unwrap()
                .include_tests
        );
    }
    #[test]
    fn inventory_preserves_multiple_ranges_of_one_callable() {
        let source = "void run();\nvoid run() {}\n";
        let project = InlineTestProject::new().file("methods.cpp", source).build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        assert_eq!(result.records.len(), 2, "{result:?}");
        assert_eq!(
            result.records[0].declaration_id,
            result.records[1].declaration_id
        );
        assert_ne!(result.records[0].site_id, result.records[1].site_id);
        assert_eq!(result.records[0].source, "void run();");
        assert_eq!(result.records[1].source, "void run() {}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15052: list_function_sources site_id must remain unchanged for bifrost-service similarity document ids"
    )]
    fn identical_files_keep_path_scoped_function_site_ids() {
        let source = "def run():\n    return 1\n";
        let project = InlineTestProject::new()
            .file("a.py", source)
            .file("b.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        assert_eq!(result.records.len(), 2, "{result:?}");
        let a = result
            .records
            .iter()
            .find(|record| record.rel_path == "a.py")
            .unwrap();
        let b = result
            .records
            .iter()
            .find(|record| record.rel_path == "b.py")
            .unwrap();
        for record in [a, b] {
            assert_eq!(
                record.site_id,
                format!(
                    "{}:{}-{}",
                    record.declaration_id, record.start_byte, record.end_byte
                )
            );
        }
        assert_ne!(a.site_id, b.site_id);
        let repeated =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        for record in [a, b] {
            assert_eq!(
                repeated
                    .records
                    .iter()
                    .find(|candidate| candidate.rel_path == record.rel_path)
                    .unwrap()
                    .site_id,
                record.site_id
            );
        }
    }

    /// A cold workspace names Rust functions and marks test code from the
    /// source walk of its Cargo targets, without preparing Rust resolution.
    #[test]
    fn rust_inventory_answers_from_the_source_walk_without_resolution() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"placed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "#[path = \"detail/by_path.rs\"]\npub mod renamed;\n\
                 pub mod host {\n    include!(\"included.rs\");\n}\n\
                 #[cfg(test)]\nmod checks;\n\
                 #[cfg(unknown_flag)]\nmod undecided;\n\
                 pub fn root() {}\n",
            )
            .file("src/detail/by_path.rs", "pub fn by_path() {}\n")
            .file("src/included.rs", "pub fn included() {}\n")
            .file("src/checks.rs", "pub fn helper() {}\n")
            .file("src/undecided.rs", "pub fn undecided() {}\n")
            .file("src/unmounted.rs", "pub fn unmounted() {}\n")
            .file("tests/it.rs", "pub fn integration() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let listed = || {
            let result =
                list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
            let mut records: Vec<_> = result
                .records
                .iter()
                .map(|record| {
                    (
                        record.rel_path.clone(),
                        record.fq_name.clone(),
                        record.is_test,
                    )
                })
                .collect();
            records.sort();
            (records, format!("{:?}", result.incomplete))
        };
        let (records, incomplete) = listed();
        assert_eq!(
            (
                records
                    .iter()
                    .map(|(path, name, is_test)| (path.as_str(), name.as_str(), *is_test))
                    .collect::<Vec<_>>(),
                incomplete.as_str()
            ),
            (
                vec![
                    ("src/checks.rs", "placed.checks.helper", Some(true)),
                    (
                        "src/detail/by_path.rs",
                        "placed.renamed.by_path",
                        Some(false)
                    ),
                    ("src/included.rs", "placed.host.included", Some(false)),
                    ("src/lib.rs", "placed.root", Some(false)),
                    (
                        "src/unmounted.rs",
                        "placed.unmounted.unmounted",
                        Some(false)
                    ),
                    ("tests/it.rs", "placed.tests.it.integration", Some(true)),
                ],
                // The walk cannot decide `unknown_flag`, so src/undecided.rs
                // has no record.
                "[ToolResultIncomplete { reason: SemanticEvidenceIncomplete, detail: Some(\"rust_placement_gap\") }]"
            )
        );
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let snapshot = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        assert!(
            !store.rust_resolution_context_ready(&snapshot).unwrap(),
            "the inventory must not prepare Rust resolution"
        );
        // The answer does not depend on whether resolution was prepared since.
        crate::engine_tests::prepare_rust_resolution(&workspace);
        assert!(store.rust_resolution_context_ready(&snapshot).unwrap());
        assert_eq!(listed(), (records, incomplete));
    }

    /// A file no Cargo target compiles that includes a file outside the Rust
    /// selection can hide a mount of any file, so a file with no proven
    /// production route has no test verdict.
    #[test]
    fn rust_inventory_leaves_test_verdicts_open_when_an_unmounted_file_hides_mounts() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"placed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "#[cfg(test)]\nmod checks;\npub fn root() {}\n",
            )
            .file("src/checks.rs", "pub fn helper() {}\n")
            .file("scratch/orphan.rs", "include!(\"generated.inc\");\n")
            .file("scratch/generated.inc", "mod hidden;\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        let mut records: Vec<_> = result
            .records
            .iter()
            .map(|record| (record.rel_path.as_str(), record.is_test))
            .collect();
        records.sort();
        assert_eq!(
            (records, format!("{:?}", result.incomplete)),
            (
                vec![("src/checks.rs", None), ("src/lib.rs", Some(false))],
                "[]".to_owned()
            )
        );
    }

    /// One inventory request builds the source walk index once, also when the
    /// retention budget keeps none of it between reads.
    #[test]
    fn rust_inventory_builds_the_source_walk_index_once_without_retention() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"placed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a;\npub fn root() {}\npub fn other() {}\n",
            )
            .file("src/a.rs", "pub fn a() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(1),
            ..AnalyzerConfig::default()
        });
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let result =
            list_function_sources(workspace.analyzer(), ListFunctionSourcesParams::default());
        assert_eq!(
            (result.records.len(), format!("{:?}", result.incomplete)),
            (3, "[]".to_owned())
        );
        assert_eq!(store.rust_source_placement_index_builds(), 1);
        // The budget retained nothing: a read outside the request builds again.
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        store
            .rust_source_placement_index(&snapshots, &brokk_bifrost_core::CancellationToken::new())
            .unwrap();
        assert_eq!(store.rust_source_placement_index_builds(), 2);
    }
}
