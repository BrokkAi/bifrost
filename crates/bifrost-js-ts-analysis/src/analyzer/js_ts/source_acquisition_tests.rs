//! Selected-view source acquisition on the JS/TS usage scans (#14869, #14923).
//!
//! Each case indexes a workspace through a project whose selected view then
//! refuses a source, or serves other bytes for it. The scan must report the
//! file as unavailable coverage instead of reading it as holding no usage.

use super::refusing_project::refusing_typescript_project;
use crate::JsTsExportUsageGraphStrategy;
use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;
use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;
use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;

fn usages_of(
    analyzer: &crate::TypescriptAnalyzer,
    target: &CodeUnit,
    scanned: &[&ProjectFile],
) -> GraphUsageOutcome {
    let candidates: HashSet<ProjectFile> = scanned.iter().map(|file| (*file).clone()).collect();
    JsTsExportUsageGraphStrategy::new().find_graph_usages(
        analyzer,
        std::slice::from_ref(target),
        &UsageScanScope::new(&candidates),
        100,
    )
}

fn result_of(outcome: &GraphUsageOutcome) -> &FuzzyResult {
    match outcome {
        GraphUsageOutcome::Resolved(result)
        | GraphUsageOutcome::ResolvedWithAdvisories { result, .. }
        | GraphUsageOutcome::SourceIncomplete { result, .. } => result,
        other => panic!("the scan produced no usage result: {other:?}"),
    }
}

fn proven_hit_offsets(outcome: &GraphUsageOutcome, file: &ProjectFile) -> Vec<usize> {
    result_of(outcome)
        .all_hits_including_imports()
        .into_iter()
        .filter(|hit| &hit.file == file)
        .map(|hit| hit.start_offset)
        .collect()
}

const SIBLING_FILES: [(&str, &str); 3] = [
    ("lib.ts", "export function target() {}\n"),
    (
        "a.ts",
        "import { target } from \"./lib\";\nexport function fromA() { target(); }\n",
    ),
    (
        "b.ts",
        "import { target } from \"./lib\";\nexport function fromB() { target(); }\n",
    ),
];

fn sibling_fixture(
    refused: &[&str],
) -> (
    tempfile::TempDir,
    std::sync::Arc<super::refusing_project::RefusingReadProject>,
    crate::TypescriptAnalyzer,
    CodeUnit,
) {
    let (temp, project, analyzer) = refusing_typescript_project(&SIBLING_FILES, refused);
    let lib = ProjectFile::new(project_root(&analyzer), "lib.ts");
    let target = analyzer
        .declarations(&lib)
        .into_iter()
        .find(|unit| unit.identifier() == "target")
        .expect("target declaration");
    (temp, project, analyzer, target)
}

fn project_root(analyzer: &crate::TypescriptAnalyzer) -> std::path::PathBuf {
    analyzer.project().root().to_path_buf()
}

#[test]
#[hardwon(
    "#14923: a seed-scan file the selected view refused was dropped, so a sibling's hits read as a complete answer"
)]
fn unreadable_scan_file_makes_the_usage_result_incomplete_beside_sibling_hits() {
    let (_temp, project, analyzer, target) = sibling_fixture(&["b.ts"]);
    let root = project_root(&analyzer);
    let a = ProjectFile::new(root.clone(), "a.ts");
    let b = ProjectFile::new(root.clone(), "b.ts");
    let lib = ProjectFile::new(root, "lib.ts");

    // Control: while the view reads every file both callers are proven.
    let complete = usages_of(&analyzer, &target, &[&a, &b, &lib]);
    assert!(
        !matches!(complete, GraphUsageOutcome::SourceIncomplete { .. }),
        "{complete:?}"
    );
    assert!(
        !proven_hit_offsets(&complete, &a).is_empty(),
        "{complete:?}"
    );
    assert!(
        !proven_hit_offsets(&complete, &b).is_empty(),
        "{complete:?}"
    );

    project.arm(true);
    let partial = usages_of(&analyzer, &target, &[&a, &b, &lib]);
    let GraphUsageOutcome::SourceIncomplete {
        result,
        unavailable_sources,
    } = &partial
    else {
        panic!("a refused scan file must be reported as unavailable coverage: {partial:?}");
    };
    assert_eq!(unavailable_sources, &vec![b.clone()]);
    assert!(
        matches!(result, FuzzyResult::Incomplete { .. }),
        "{result:?}"
    );
    // The sibling's proven hit survives; the refused file proves nothing.
    assert!(!proven_hit_offsets(&partial, &a).is_empty(), "{partial:?}");
    assert!(proven_hit_offsets(&partial, &b).is_empty(), "{partial:?}");
}

#[test]
#[hardwon(
    "#14923: a scan file whose selected bytes differ from the indexed bytes was parsed against indexed ranges"
)]
fn scan_file_with_other_selected_bytes_is_unavailable_coverage() {
    let (_temp, project, analyzer, target) = sibling_fixture(&[]);
    let root = project_root(&analyzer);
    let a = ProjectFile::new(root.clone(), "a.ts");
    let b = ProjectFile::new(root, "b.ts");
    let control = usages_of(&analyzer, &target, &[&a, &b]);
    assert!(
        !matches!(control, GraphUsageOutcome::SourceIncomplete { .. }),
        "{control:?}"
    );

    project.substitute("b.ts", "export const unrelated = 1;\n");
    project.arm(true);
    let outcome = usages_of(&analyzer, &target, &[&a, &b]);
    let GraphUsageOutcome::SourceIncomplete {
        unavailable_sources,
        ..
    } = &outcome
    else {
        panic!("a source that is not the indexed source must not be scanned: {outcome:?}");
    };
    assert_eq!(unavailable_sources, &vec![b]);
}

#[test]
#[hardwon(
    "#14923: an imported factory whose source the view refused still let the retry settle the receiver site"
)]
fn unreadable_imported_factory_keeps_the_receiver_site_unproven_and_the_scan_incomplete() {
    let consumer = r#"
import { fetchLatest, fetchOther } from "./fetch";

export async function run() {
  const result = await fetchLatest();
  const wanted = result.sha;
  const other = await fetchOther();
  const decoy = other.sha;
  return wanted + decoy;
}
"#;
    let fetch = r#"
export type LatestResult = { success: boolean; sha?: string };
export type OtherResult = { success: boolean; sha?: string };

export async function fetchLatest(): Promise<LatestResult> {
  if (Date.now() > 0) return { success: false, sha: undefined };
  return { success: true, sha: "latest" };
}

export async function fetchOther(): Promise<OtherResult> {
  return { success: true, sha: "other" };
}
"#;
    let (_temp, project, analyzer) = refusing_typescript_project(
        &[("fetch.ts", fetch), ("consumer.ts", consumer)],
        &["fetch.ts"],
    );
    let root = project_root(&analyzer);
    let fetch_file = ProjectFile::new(root.clone(), "fetch.ts");
    let consumer_file = ProjectFile::new(root, "consumer.ts");
    let target = analyzer
        .declarations(&fetch_file)
        .into_iter()
        .find(|unit| unit.is_field() && unit.fq_name() == "fetchLatest.sha")
        .expect("synthetic fetchLatest.sha return-surface declaration");
    let wanted = consumer.find("result.sha").expect("wanted reference") + "result.".len();

    // Control: with the factory source readable the site is proven.
    let control = usages_of(&analyzer, &target, &[&consumer_file]);
    assert!(
        proven_hit_offsets(&control, &consumer_file).contains(&wanted),
        "{control:?}"
    );

    // The scan set holds only the consumer, so the factory source is read only
    // by the receiver summary of `fetchLatest()`.
    project.arm(true);
    let outcome = usages_of(&analyzer, &target, &[&consumer_file]);
    let GraphUsageOutcome::SourceIncomplete {
        unavailable_sources,
        ..
    } = &outcome
    else {
        panic!(
            "an unreadable factory source must be reported as unavailable coverage: {outcome:?}"
        );
    };
    assert_eq!(unavailable_sources, &vec![fetch_file]);
    let proven: BTreeSet<usize> = proven_hit_offsets(&outcome, &consumer_file)
        .into_iter()
        .collect();
    assert!(
        !proven.contains(&wanted),
        "the survivors of a failed summary must not settle the site: {outcome:?}"
    );
}

#[test]
fn refused_later_package_probe_does_not_certify_import_edges() {
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::capabilities::{
        ImportAnalysisProvider, ImportFileCompleteness,
    };
    use brokk_bifrost_core::analyzer::project::{
        FilesystemProject, Project, ProjectSourceSnapshot,
    };
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use std::{path::Path, sync::Arc};
    struct Refused(FilesystemProject);
    impl Project for Refused {
        fn root(&self) -> &Path {
            self.0.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.0.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.all_files()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.0.file_by_rel_path(path)
        }
        fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
            if path == Path::new("fallback.ts") {
                (None, WorkspacePathKind::Refused)
            } else {
                self.0.lookup_literal(path)
            }
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<ProjectSourceSnapshot>> {
            self.0.read_source_snapshot_limited(file, max)
        }
    }
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("package.json"),
        r##"{"name":"p","exports":{".":["./asset.vue","./fallback.ts"]}}"##,
    )
    .unwrap();
    std::fs::write(temp.path().join("asset.vue"), "asset").unwrap();
    std::fs::write(temp.path().join("app.ts"), "import 'p';\n").unwrap();
    let project = Arc::new(Refused(FilesystemProject::new(temp.path()).unwrap()));
    let source = ProjectFile::new(temp.path(), "app.ts");
    let analyzer = crate::TypescriptAnalyzer::new(project as Arc<dyn Project>);
    let mut visited = false;
    let outcome = analyzer.for_each_import_edge_facts_from_infos_with_gaps(
        &[source],
        None,
        &Default::default(),
        None,
        &mut |_, _, _, completeness| {
            visited = true;
            assert_eq!(completeness, ImportFileCompleteness::Partial);
            true
        },
    );
    assert!(visited, "visitor did not run: {outcome:?}");
}

#[test]
#[hardwon("#21769: a root fallback array nested under a condition did not order its alternatives")]
fn root_fallback_origin_changes_invalidate_receipts_in_both_directions() {
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
        ReadVerdict, capture_query_reads,
    };
    use brokk_bifrost_analysis::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
    let conditional =
        r#"{"name":"p","exports":{".":{"browser":"./first.mjs","default":"./fallback.ts"}}}"#;
    // The nested array is the #21769 shape: a fallback array under a condition.
    for array in [
        r#"{"name":"p","exports":{".":["./first.mjs","./fallback.ts"]}}"#,
        r#"{"name":"p","exports":{".":{"import":["./first.mjs","./fallback.ts"]}}}"#,
    ] {
        let fixture = InlineTestProject::new()
            .file("package.json", conditional)
            .file("first.mjs", "export const x = 1;")
            .file("fallback.ts", "export const x = 1;")
            .file("app.ts", "import 'p';")
            .build();
        let base = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let capture =
            |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
                let host = super::providers::resolve_js_ts_source(
                    workspace.analyzer(),
                    Language::TypeScript,
                )
                .unwrap();
                let file = ProjectFile::new(host.project().root(), "app.ts");
                capture_query_reads(workspace.analyzer(), || {
                    resolve_js_ts_binder_module(
                        host.project(),
                        &file,
                        "p",
                        Language::TypeScript,
                        Some(host.alias_resolver()),
                    )
                })
            };
        let (first, first_reads) = capture(&base);
        assert!(
            matches!(first, JsTsModuleResolution::Resolved(_)),
            "{first:?}"
        );
        fixture.file("package.json").write(array).unwrap();
        let head = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let (second, second_reads) = capture(&head);
        assert!(
            matches!(second, JsTsModuleResolution::Unanalyzed(_)),
            "{second:?}"
        );
        for (old, new, reads) in [
            (&base, &head, first_reads.keys()),
            (&head, &base, second_reads.keys()),
        ] {
            let result = brokk_bifrost_analysis::analyzer::read_verification::verify_read_set(
                new,
                &ChangedFacts::between(old, new),
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                &reads,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert_ne!(result, ReadVerdict::Unchanged);
        }
    }
}
