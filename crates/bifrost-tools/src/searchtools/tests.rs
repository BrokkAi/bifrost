use crate::searchtools::navigation::SearchSymbolsParams;

mod rendered_overload;
mod scan_lexical_limits;

use crate::searchtools::navigation::search_symbols_with_cancellation;

use crate::searchtools::navigation::search_symbols_with_cap;

use crate::searchtools::scan_usages::render_symbol_usages;

use crate::searchtools::scan_usages::usage_failure_hint;

use crate::searchtools::summaries::SummariesParams;

use crate::searchtools::selectors::DefinitionCandidateRenderCache;

use crate::searchtools::scan_usages::ScanUsageRequest;

use crate::searchtools::scan_usages::ScanUsagesAbsenceCaveat;

use crate::searchtools::scan_usages::ScanUsagesByLocationParams;

use crate::searchtools::scan_usages::ScanUsagesCandidateFilesSample;

use crate::searchtools::scan_usages::ScanUsagesExecutionContext;

use crate::searchtools::scan_usages::ScanUsagesIncompleteReason;

use crate::searchtools::scan_usages::ScanUsagesStatus;

use crate::searchtools::scan_usages::ScanUsagesSurface;

use crate::searchtools::scan_usages::ScanUsagesTarget;

use crate::searchtools::scan_usages::ScanUsagesWorkEntry;

use crate::searchtools::navigation::SymbolLookupParams;

use crate::searchtools::sources::SymbolSourcesResult;

use crate::searchtools::scan_usages::SymbolUsageRenderState;

use crate::searchtools::scan_usages::UsageFailureInfo;

use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;

use crate::searchtools::scan_usages::UsageHitRow;

use crate::searchtools::scan_usages::UsageRendering;

use crate::searchtools::scan_usages::classify_scan_usages_entry;

use crate::searchtools::selectors::definition_candidate_from_range;

use crate::searchtools::summaries::get_summaries;

use crate::searchtools::sources::get_symbol_sources;

use crate::searchtools::resolve_file_patterns;

use crate::searchtools::scan_usages::scan_usages_by_location_with_context;

use crate::searchtools::sources::symbol_source_candidate_files;

use crate::searchtools::scan_usages::function_like_macro_query;

use crate::searchtools::summaries::route_summary_targets;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::model::DeclarationInfo;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use crate::searchtools_render::RenderOptions;

use crate::searchtools_render::RenderText;

use brokk_bifrost_analysis::test_support::rel_paths;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Debug)]
struct CountingProject {
    root: PathBuf,
    files: BTreeSet<ProjectFile>,
}

impl CountingProject {
    fn new(root: PathBuf, files: BTreeSet<ProjectFile>) -> Self {
        Self { root, files }
    }
}

impl Project for CountingProject {
    fn root(&self) -> &Path {
        &self.root
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        BTreeSet::from([Language::Java])
    }

    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        Ok(self.files.clone())
    }

    fn analyzable_files(&self, _language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        Ok(self.files.clone())
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let file = ProjectFile::new(self.root.clone(), rel_path.to_path_buf());
        self.files.contains(&file).then_some(file)
    }
}

struct CountingAnalyzer {
    project: CountingProject,
    /// Workspace files this analyzer has NOT analyzed. They stay in the
    /// project listing, which is what a real workspace looks like: the listing
    /// is every git-visible file, the analyzed set is the subset the store
    /// holds parsed declarations for.
    unanalyzed: BTreeSet<ProjectFile>,
    analyzed_files_calls: AtomicUsize,
    /// Files offered to `retain_analyzed`, summed over calls. This is the
    /// complexity signal for #1738: a glob request must offer only the files
    /// its pattern matched, never the workspace.
    retain_analyzed_candidates: AtomicUsize,
    retain_analyzed_calls: AtomicUsize,
    search_definitions_calls: AtomicUsize,
    observed_search_request: std::sync::Mutex<Option<u64>>,
    /// Declarations `search_definitions` reports, which the default
    /// `IAnalyzer::search_symbol_candidates` turns into search candidates.
    /// Empty unless a test asks for them, so every other test is unaffected.
    search_definition_results: BTreeSet<CodeUnit>,
}

impl CountingAnalyzer {
    fn new(root: PathBuf, rel_paths: &[&str]) -> Self {
        let files = rel_paths
            .iter()
            .map(|rel_path| ProjectFile::new(root.clone(), *rel_path))
            .collect();
        Self {
            project: CountingProject::new(root, files),
            unanalyzed: BTreeSet::new(),
            analyzed_files_calls: AtomicUsize::new(0),
            retain_analyzed_candidates: AtomicUsize::new(0),
            retain_analyzed_calls: AtomicUsize::new(0),
            search_definitions_calls: AtomicUsize::new(0),
            observed_search_request: Default::default(),
            search_definition_results: BTreeSet::new(),
        }
    }

    /// Add workspace files the listing shows but the analyzer never indexed.
    fn with_unanalyzed(mut self, rel_paths: &[&str]) -> Self {
        for rel_path in rel_paths {
            let file = ProjectFile::new(self.project.root.clone(), *rel_path);
            self.project.files.insert(file.clone());
            self.unanalyzed.insert(file);
        }
        self
    }

    fn with_search_definitions(mut self, code_units: impl IntoIterator<Item = CodeUnit>) -> Self {
        self.search_definition_results = code_units.into_iter().collect();
        self
    }

    fn analyzed_files_calls(&self) -> usize {
        self.analyzed_files_calls.load(Ordering::Relaxed)
    }

    fn retain_analyzed_candidates(&self) -> usize {
        self.retain_analyzed_candidates.load(Ordering::Relaxed)
    }

    fn retain_analyzed_calls(&self) -> usize {
        self.retain_analyzed_calls.load(Ordering::Relaxed)
    }

    fn search_definitions_calls(&self) -> usize {
        self.search_definitions_calls.load(Ordering::Relaxed)
    }
}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

impl CodeUnitIndex for CountingAnalyzer {
    fn enclosing_code_unit(&self, _file: &ProjectFile, _range: &Range) -> Option<CodeUnit> {
        None
    }

    fn enclosing_code_unit_for_lines(
        &self,
        _file: &ProjectFile,
        _start_line: usize,
        _end_line: usize,
    ) -> Option<CodeUnit> {
        None
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        self.analyzed_files_calls.fetch_add(1, Ordering::Relaxed);
        self.project
            .files
            .iter()
            .filter(|file| !self.unanalyzed.contains(*file))
            .cloned()
            .collect()
    }

    /// Answers from the same set `analyzed_files` reports, but counts the
    /// candidates it was offered instead of reporting the whole workspace.
    /// A real persisted analyzer settles these with one store query; the fake
    /// only has to charge for the size of the question.
    fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
        self.retain_analyzed_calls.fetch_add(1, Ordering::Relaxed);
        self.retain_analyzed_candidates
            .fetch_add(candidates.len(), Ordering::Relaxed);
        let mut retained: Vec<_> = candidates
            .iter()
            .filter(|file| self.project.files.contains(*file) && !self.unanalyzed.contains(*file))
            .cloned()
            .collect();
        retained.sort();
        retained
    }

    fn languages(&self) -> BTreeSet<Language> {
        BTreeSet::from([Language::Java])
    }

    fn project(&self) -> &dyn Project {
        &self.project
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(std::iter::empty())
    }

    fn get_declarations(&self, _file: &ProjectFile) -> BTreeSet<CodeUnit> {
        BTreeSet::new()
    }

    fn get_definitions(&self, _fq_name: &str) -> Vec<CodeUnit> {
        Vec::new()
    }

    fn get_direct_children(&self, _code_unit: &CodeUnit) -> Vec<CodeUnit> {
        Vec::new()
    }

    // `ranges_of` defaults to this, so overriding `ranges` alone keeps the two
    // consistent for every caller.
    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        if !self.search_definition_results.contains(code_unit) {
            return Vec::new();
        }
        vec![Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        }]
    }

    fn get_skeleton(&self, _code_unit: &CodeUnit) -> Option<String> {
        None
    }

    fn get_skeleton_header(&self, _code_unit: &CodeUnit) -> Option<String> {
        None
    }

    fn get_source(&self, _code_unit: &CodeUnit, _include_comments: bool) -> Option<String> {
        None
    }

    fn get_sources(&self, _code_unit: &CodeUnit, _include_comments: bool) -> BTreeSet<String> {
        BTreeSet::new()
    }

    fn search_definitions(&self, _pattern: &str, _auto_quote: bool) -> BTreeSet<CodeUnit> {
        *self.observed_search_request.lock().unwrap() =
            brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request().map(|r| r.id());
        self.search_definitions_calls
            .fetch_add(1, Ordering::Relaxed);
        self.search_definition_results.clone()
    }

    fn has_complete_symbol_lookup_index(&self) -> bool {
        true
    }
}

impl IAnalyzer for CountingAnalyzer {
    fn update_with_listing(
        &self,
        _changed_files: &BTreeSet<ProjectFile>,
        _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        Self {
            project: CountingProject::new(self.project.root.clone(), self.project.files.clone()),
            unanalyzed: self.unanalyzed.clone(),
            analyzed_files_calls: AtomicUsize::new(self.analyzed_files_calls()),
            retain_analyzed_candidates: AtomicUsize::new(self.retain_analyzed_candidates()),
            retain_analyzed_calls: AtomicUsize::new(self.retain_analyzed_calls()),
            search_definitions_calls: AtomicUsize::new(self.search_definitions_calls()),
            observed_search_request: Default::default(),
            search_definition_results: self.search_definition_results.clone(),
        }
    }

    fn update_all(&self) -> Self {
        self.update(&BTreeSet::new())
    }

    fn is_access_expression(
        &self,
        _file: &ProjectFile,
        _start_byte: usize,
        _end_byte: usize,
    ) -> bool {
        false
    }

    fn find_nearest_declaration(
        &self,
        _file: &ProjectFile,
        _start_byte: usize,
        _end_byte: usize,
        _ident: &str,
    ) -> Option<DeclarationInfo> {
        None
    }

    fn list_symbols(&self, file: &ProjectFile) -> String {
        format!(
            "- {}",
            brokk_bifrost_core::path_utils::rel_path_string(file).replace('/', "_")
        )
    }
}

#[test]
fn broad_navigation_fallback_omits_unproven_columns() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "Broken.java");
    file.write("???\n").unwrap();
    let analyzer = CountingAnalyzer::new(root, &["Broken.java"]);
    let code_unit = CodeUnit::new(file, CodeUnitType::Function, "", "missing");
    let declaration_range = Range {
        start_byte: 0,
        end_byte: 3,
        start_line: 1,
        end_line: 1,
    };
    let target = brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationTarget {
        code_unit,
        declaration_range: Some(declaration_range),
    };

    let (range, columns) = DefinitionCandidateRenderCache::default()
        .navigation_display_range(&analyzer, &target)
        .expect("broad fallback range");
    assert_eq!(range, declaration_range);
    assert_eq!(columns, None);

    let candidate = definition_candidate_from_range(&analyzer, &target.code_unit, range, columns);
    let value = serde_json::to_value(candidate).unwrap();
    assert!(value.get("start_column").is_none(), "{value}");
    assert!(value.get("end_column").is_none(), "{value}");
}

#[test]
fn complete_symbol_index_skips_enclosing_owner_regex_scan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let analyzer = CountingAnalyzer::new(root, &["Broken.java"]);
    let result = SymbolSourcesResult {
        sources: Vec::new(),
        not_found: vec![crate::searchtools::selectors::NotFoundInput {
            input: "missing.Owner.member".to_string(),
            note: None,
            analyzer_owned: None,
        }],
        ambiguous: Vec::new(),
        ambiguous_paths: Vec::new(),
        too_broad: Vec::new(),
        complete: true,
        incomplete: Vec::new(),
    };

    let files = symbol_source_candidate_files(&analyzer, &result);

    assert!(files.is_empty());
    assert_eq!(analyzer.search_definitions_calls(), 0);
}

#[brokk_bifrost_test_macros::hardwon(
    "#1707: Runs a real Rust declaration through semantic outcome-key generation twice and verifies cached declaration context is reused once"
)]
#[test]
fn definition_outcome_key_reuses_declaration_context() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    let fixture =
        AnalyzerFixture::new_for_language(Language::Rust, &[("lib.rs", "pub fn target() {}\n")]);
    let analyzer = fixture.analyzer.analyzer();
    crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
    let unit = analyzer
        .search_definitions("target", false)
        .into_iter()
        .next()
        .expect("target declaration");
    let outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status: DefinitionLookupStatus::Resolved,
        reference: None,
        definitions: vec![unit],
        lexical_definition: None,
        diagnostics: Vec::new(),
    };
    let mut render_cache = DefinitionCandidateRenderCache::default();

    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let first = crate::searchtools::definitions::semantic_outcome_key(
        analyzer,
        token,
        &outcome,
        &mut render_cache,
    );
    let second = crate::searchtools::definitions::semantic_outcome_key(
        analyzer,
        token,
        &outcome,
        &mut render_cache,
    );

    assert_eq!(first, second);
    assert_eq!(render_cache.declaration_context_count(), 1);
}

#[brokk_bifrost_test_macros::hardwon(
    "0f945d6a0f14: Python file summaries emitted module functions twice through top-level and synthetic-module ownership"
)]
#[test]
fn python_module_functions_are_not_duplicated_in_file_summary() {
    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_python_analysis::analyzer::python::PythonAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    // Module-level Python defs are registered both as their own top-level
    // declarations and as children of the synthetic module unit (which is
    // itself top-level), so the file-summary recursion previously emitted each
    // one twice. The file summary must list each declaration exactly once.
    let source = "\
def alpha(x):
return x

def beta(y):
return y + 1

def gamma():
return 0
";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), std::path::PathBuf::from("mod.py"));
    file.write(source).unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));

    let result = crate::searchtools::summaries::summarize_files(&analyzer, vec![file]);
    let block = result.summaries.first().expect("one file summary");
    let names: Vec<&str> = block.elements.iter().map(|e| e.symbol.as_str()).collect();
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        names.len(),
        unique.len(),
        "each module-level function must appear once, got {names:?}"
    );
    assert_eq!(
        unique.len(),
        3,
        "expected alpha/beta/gamma once each, got {names:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#1431: Fix regression #1431: a Java source block using CR-only line endings must report the same multi-line span as its content"
)]
#[test]
fn issue_1431_source_block_end_line_counts_cr_only_terminators() {
    use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::TestProject;

    // CR-only line endings (\r with no \n, classic Mac convention) surfaced the
    // text.lines() undercount in SourceBlock end_line: lines() splits on \n
    // alone, so a multi-row declaration read as one line and end_line collapsed
    // onto start_line (#1431).
    let source = "public class A {\r    @Deprecated\r    public void m() {\r    }\r}\r";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), std::path::PathBuf::from("A.java"))
        .write(source)
        .unwrap();
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));

    let unit = analyzer
        .search_definitions("m", false)
        .into_iter()
        .find(|unit| unit.fq_name().contains(".m"))
        .expect("method unit");
    let blocks = get_symbol_sources(
        &analyzer,
        SymbolLookupParams {
            symbols: vec![unit.fq_name()],
        },
    )
    .sources;
    let block = blocks
        .iter()
        .find(|block| block.text.contains("public void m"))
        .expect("source block for m");

    assert!(block.text.contains('\r'), "{block:#?}");
    let expected_rows = block.text.trim_end_matches('\r').split('\r').count();
    assert!(
        expected_rows > 1,
        "test needs a multi-row declaration, got {block:#?}"
    );
    assert_eq!(
        block.end_line - block.start_line + 1,
        expected_rows,
        "end_line must count CR-only terminators like start_line does: {block:#?}"
    );
}

#[test]
fn missing_explicit_source_paths_skip_fuzzy_symbol_resolution() {
    let root = std::env::current_dir().unwrap();
    let analyzer = CountingAnalyzer::new(root, &["src/Present.java"]);
    let targets = [
        "src/analyzer/semantic_model/overlay.rs",
        r"src\analyzer\semantic_model\overlay.rs",
        "web/components/App.vue",
        r"views\Home.cshtml",
    ];

    let sources = get_symbol_sources(
        &analyzer,
        SymbolLookupParams {
            symbols: targets.iter().map(|target| target.to_string()).collect(),
        },
    );
    assert_eq!(targets.len(), sources.not_found.len(), "{sources:#?}");
    assert!(sources.sources.is_empty(), "{sources:#?}");

    let summaries = get_summaries(
        &analyzer,
        SummariesParams {
            targets: targets.iter().map(|target| target.to_string()).collect(),
        },
    );
    assert_eq!(targets.len(), summaries.not_found.len(), "{summaries:#?}");
    assert!(summaries.summaries.is_empty(), "{summaries:#?}");
    assert_eq!(
        0,
        analyzer.search_definitions_calls(),
        "explicit missing source paths must not enter fuzzy symbol resolution"
    );
    assert_eq!(
        0,
        analyzer.analyzed_files_calls(),
        "explicit missing source paths must not enumerate files for nonexistent directories"
    );
}

#[test]
fn complete_symbol_index_miss_skips_broad_fuzzy_scan() {
    let root = std::env::current_dir().unwrap();
    let analyzer = CountingAnalyzer::new(root, &["src/Present.java"]);

    let sources = get_symbol_sources(
        &analyzer,
        SymbolLookupParams {
            symbols: vec!["org.example.MissingType".to_string()],
        },
    );

    assert_eq!(1, sources.not_found.len(), "{sources:#?}");
    assert!(sources.sources.is_empty(), "{sources:#?}");
    assert_eq!(
        0,
        analyzer.search_definitions_calls(),
        "a complete index makes a qualified miss conclusive"
    );
}

#[test]
fn missing_extensionless_directory_paths_skip_package_and_fuzzy_resolution() {
    let root = std::env::current_dir().unwrap();
    let analyzer = CountingAnalyzer::new(root, &["src/Present.java"]);
    let summaries = get_summaries(
        &analyzer,
        SummariesParams {
            targets: vec!["pkg/admission/plugin/webhook".to_string()],
        },
    );

    assert_eq!(1, summaries.not_found.len(), "{summaries:#?}");
    assert!(summaries.summaries.is_empty(), "{summaries:#?}");
    assert_eq!(
        0,
        analyzer.search_definitions_calls(),
        "missing relative directory paths must not enter fuzzy symbol resolution"
    );
    assert_eq!(
        0,
        analyzer.analyzed_files_calls(),
        "missing relative directory paths must not enumerate analyzed files"
    );
}

/// A glob resolves against the workspace listing and validates only what it
/// matched. It must never enumerate the analyzed set, which on a large
/// workspace is a live-filesystem scan plus a whole-workspace store query per
/// language, per request (#1738).
#[test]
fn glob_file_pattern_validates_only_matched_files() {
    let root = std::env::current_dir().unwrap();
    let mut workspace: Vec<_> = (0..200)
        .map(|index| format!("wide/W{index:03}.java"))
        .collect();
    workspace.push("nested/B.java".to_string());
    workspace.push("notes.txt".to_string());
    let rel_path_refs: Vec<_> = workspace.iter().map(String::as_str).collect();
    let analyzer = CountingAnalyzer::new(root, &rel_path_refs);

    let files = resolve_file_patterns(&analyzer, &["nested/*.java".to_string()], None);

    assert_eq!(vec!["nested/B.java"], rel_paths(&files.files));
    assert!(files.ambiguous_paths.is_empty());
    assert_eq!(
        0,
        analyzer.analyzed_files_calls(),
        "a glob must not enumerate the analyzed universe"
    );
    assert_eq!(
        1,
        analyzer.retain_analyzed_candidates(),
        "only the matched file may be validated, not the 202-file workspace"
    );
}

/// The listing is a superset of the analyzed set, so validation is what keeps a
/// listed-but-unindexed file out of a glob result. Without it a `.java` file the
/// store never parsed would come back as a summary built from a raw excerpt.
#[test]
fn glob_target_excludes_listed_but_unanalyzed_file() {
    let root = std::env::current_dir().unwrap();
    let analyzer =
        CountingAnalyzer::new(root, &["nested/B.java"]).with_unanalyzed(&["nested/Ghost.java"]);

    let files = resolve_file_patterns(&analyzer, &["nested/*.java".to_string()], None);

    assert_eq!(vec!["nested/B.java"], rel_paths(&files.files));
    assert_eq!(
        2,
        analyzer.retain_analyzed_candidates(),
        "both listed files are candidates; validation is what rejects one"
    );
}

/// The fan-out cap decides on the match count alone. A target the tool is going
/// to skip must not first be validated file by file: that is what made a 1.3 KB
/// `too_broad` reply cost 248 s on the Firefox tree (#1738).
#[test]
fn too_broad_glob_reports_before_validating_any_file() {
    let root = std::env::current_dir().unwrap();
    let workspace: Vec<_> = (0..25)
        .map(|index| format!("src/File{index:02}.java"))
        .collect();
    let rel_path_refs: Vec<_> = workspace.iter().map(String::as_str).collect();
    let analyzer = CountingAnalyzer::new(root, &rel_path_refs);

    let targets = route_summary_targets(&analyzer, &["src/*.java".to_string()]);

    assert_eq!(1, targets.too_broad.len(), "{targets:#?}");
    let too_broad = &targets.too_broad[0];
    assert_eq!("src/*.java", too_broad.target);
    assert_eq!(25, too_broad.matched);
    assert_eq!(
        crate::searchtools::GET_SUMMARIES_MAX_FILES_PER_TARGET,
        too_broad.cap
    );
    assert_eq!(
        vec![
            "src/File00.java",
            "src/File01.java",
            "src/File02.java",
            "src/File03.java",
            "src/File04.java",
            "src/File05.java",
            "src/File06.java",
            "src/File07.java",
            "src/File08.java",
            "src/File09.java",
        ],
        too_broad.sample
    );
    assert!(targets.file_targets.is_empty(), "{targets:#?}");
    assert_eq!(
        0,
        analyzer.retain_analyzed_calls(),
        "a rejected target must cost the match count and nothing else"
    );
    assert_eq!(0, analyzer.analyzed_files_calls());
}

#[test]
fn no_graph_seed_hint_uses_reference_arguments_for_symbol_queries() {
    let anchored = usage_failure_hint(
        ScanUsagesSurface::Reference,
        "no_graph_seed",
        None,
        true,
        false,
    )
    .unwrap();
    assert!(
        !anchored.contains("`targets`") && !anchored.contains("`symbols`"),
        "anchored query must not suggest another selector re-call: {anchored}"
    );

    let unanchored = usage_failure_hint(
        ScanUsagesSurface::Reference,
        "no_graph_seed",
        None,
        false,
        false,
    )
    .unwrap();
    assert!(
        unanchored.contains("scan_usages_by_reference")
            && unanchored.contains("symbol")
            && !unanchored.contains("`targets`"),
        "unanchored reference query should suggest a symbolic retry: {unanchored}"
    );
}

#[test]
fn function_like_macro_guidance_escapes_identifier_for_query_code() {
    let query = function_like_macro_query(Language::Cpp, r"\U000003B1");
    let value: serde_json::Value = serde_json::from_str(&query).expect("valid query_code JSON");
    assert_eq!(r"\U000003B1", value["match"]["callee"]["name"]);
}

fn scan_usage_request(symbol: &str) -> ScanUsageRequest {
    ScanUsageRequest::symbol(0, symbol.to_string())
}

fn usage_row(path: &str, line: usize) -> UsageHitRow {
    UsageHitRow {
        path: path.to_string(),
        line,
        column: Some(1),
        end_line: Some(line),
        end_column: Some(2),
        start_offset: line.saturating_sub(1),
        end_offset: line,
        enclosing: "Caller.run".to_string(),
        kind: UsageHitKind::Reference,
        reason_kind: None,
        snippet: "target();".to_string(),
        confidence: 1.0,
        reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
    }
}

fn usage_work_entry(
    symbol: &str,
    proven: Vec<UsageHitRow>,
    unproven_hits: usize,
    unproven_rows: Vec<UsageHitRow>,
    candidate_files_truncated: bool,
    reference_only_absence_note: Option<String>,
) -> ScanUsagesWorkEntry {
    ScanUsagesWorkEntry::Usage {
        request: scan_usage_request(symbol),
        state: SymbolUsageRenderState::new(
            symbol.to_string(),
            None,
            candidate_files_truncated,
            0,
            proven,
            unproven_hits,
            unproven_rows,
            None,
            reference_only_absence_note,
            Vec::new(),
            false,
        ),
        candidate_files_sample: Some(ScanUsagesCandidateFilesSample {
            scanned: vec!["scanned.rs".to_string()],
            omitted: vec!["omitted.rs".to_string()],
            omitted_count: 1,
        }),
        target_is_method: false,
        incomplete_reason: candidate_files_truncated
            .then_some(ScanUsagesIncompleteReason::CandidateFiles),
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15918: a folded request-wide read gap withdrew absence claims but the summary still counted them verified"
)]
fn a_folded_read_gap_recounts_the_scan_summary() {
    // A request-wide gap folded into a complete scan withdraws the absence
    // claim; the summary counts must follow the entries.
    use crate::searchtools::summaries::{ReadCompleted, SummaryIncompleteReason};
    let verified_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        0,
        Vec::new(),
        false,
        None,
    ));
    assert_eq!(ScanUsagesStatus::VerifiedAbsent, verified_absent.status);
    let results = vec![verified_absent];
    let mut scan = crate::searchtools::scan_usages::ScanUsagesResult {
        surface: ScanUsagesSurface::Reference,
        scope: crate::searchtools::scan_usages::ScanUsagesScope {
            include_tests: false,
            whole_workspace: true,
            session_subset: None,
            paths: Vec::new(),
            paths_omitted: None,
            ignored_paths: None,
            unmatched_paths: Vec::new(),
            unmatched_paths_omitted: None,
        },
        summary: crate::searchtools::scan_usages::build_scan_usages_summary(&results),
        results,
    };
    assert_eq!(1, scan.summary.verified_absent);
    scan.mark_read_incomplete(SummaryIncompleteReason::Cancelled);
    assert_ne!(ScanUsagesStatus::VerifiedAbsent, scan.results[0].status);
    assert_eq!(0, scan.summary.verified_absent, "{:?}", scan.summary);
    assert_eq!(1, scan.summary.unverified_absent, "{:?}", scan.summary);
    assert!(scan.summary.partial);
}

#[test]
fn scan_usages_classification_matrix_keeps_status_and_completeness_separate() {
    let found_full = classify_scan_usages_entry(&usage_work_entry(
        "target",
        vec![usage_row("caller.rs", 1)],
        0,
        Vec::new(),
        false,
        None,
    ));
    assert_eq!(ScanUsagesStatus::Found, found_full.status);
    assert!(found_full.completion.is_complete());

    let found_truncated = classify_scan_usages_entry(&usage_work_entry(
        "target",
        vec![usage_row("caller.rs", 1)],
        0,
        Vec::new(),
        true,
        None,
    ));
    assert_eq!(ScanUsagesStatus::Found, found_truncated.status);
    assert!(!found_truncated.completion.is_complete());
    assert_eq!(
        Some(ScanUsagesIncompleteReason::CandidateFiles),
        found_truncated.completion.incomplete_reason()
    );
    assert!(found_truncated.absence_caveats.is_empty());
    assert!(found_truncated.candidate_files_sample.is_some());

    let found_with_unproven = classify_scan_usages_entry(&usage_work_entry(
        "target",
        vec![usage_row("caller.rs", 1)],
        1,
        vec![usage_row("maybe.rs", 2)],
        false,
        None,
    ));
    assert_eq!(ScanUsagesStatus::Found, found_with_unproven.status);
    assert!(found_with_unproven.completion.is_complete());
    assert!(found_with_unproven.absence_caveats.is_empty());

    let found_lines_entry = usage_work_entry(
        "target",
        (0..11)
            .map(|line| usage_row("caller.rs", line + 1))
            .collect(),
        0,
        Vec::new(),
        false,
        None,
    );
    let ScanUsagesWorkEntry::Usage { state, .. } = &found_lines_entry else {
        panic!("expected usage entry");
    };
    let rendered_lines = render_symbol_usages(state);
    assert_eq!(11, rendered_lines.files[0].hits.len());
    assert!(
        rendered_lines.files[0]
            .hits
            .iter()
            .all(|hit| hit.column.is_some()
                && hit.end_line.is_some()
                && hit.end_column.is_some()
                && hit.snippet.is_none())
    );
    let found_lines = classify_scan_usages_entry(&found_lines_entry);
    assert_eq!(ScanUsagesStatus::Found, found_lines.status);
    assert_eq!(Some(UsageRendering::Lines), found_lines.rendering);
    assert!(found_lines.completion.is_complete());
    assert!(
        !crate::searchtools::scan_usages::build_scan_usages_summary(std::slice::from_ref(
            &found_lines
        ))
        .partial
    );

    let verified_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        0,
        Vec::new(),
        false,
        None,
    ));
    assert_eq!(ScanUsagesStatus::VerifiedAbsent, verified_absent.status);
    assert!(verified_absent.completion.is_complete());

    let unproven_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        1,
        vec![usage_row("caller.rs", 2)],
        false,
        None,
    ));
    assert_eq!(ScanUsagesStatus::UnverifiedAbsent, unproven_absent.status);
    assert!(unproven_absent.completion.is_complete());
    assert!(
        unproven_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::UnprovenMatches)
    );

    let truncated_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        0,
        Vec::new(),
        true,
        None,
    ));
    assert_eq!(ScanUsagesStatus::UnverifiedAbsent, truncated_absent.status);
    assert!(!truncated_absent.completion.is_complete());
    assert_eq!(
        Some(ScanUsagesIncompleteReason::CandidateFiles),
        truncated_absent.completion.incomplete_reason()
    );
    assert!(
        truncated_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::CandidateFilesTruncated)
    );
    assert!(truncated_absent.candidate_files_sample.is_some());

    let sibling_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        0,
        Vec::new(),
        false,
        Some("workspace contains .razor files; absence not verified".to_string()),
    ));
    assert_eq!(ScanUsagesStatus::UnverifiedAbsent, sibling_absent.status);
    assert!(sibling_absent.completion.is_complete());
    assert!(
        sibling_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::ReferenceOnlySiblings)
    );

    let unproven_sibling_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        1,
        vec![usage_row("maybe.rs", 2)],
        false,
        Some("workspace contains .razor files; absence not verified".to_string()),
    ));
    assert_eq!(
        ScanUsagesStatus::UnverifiedAbsent,
        unproven_sibling_absent.status
    );
    assert!(unproven_sibling_absent.completion.is_complete());
    assert!(
        unproven_sibling_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::UnprovenMatches)
    );
    assert!(
        unproven_sibling_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::ReferenceOnlySiblings)
    );

    let truncated_sibling_absent = classify_scan_usages_entry(&usage_work_entry(
        "target",
        Vec::new(),
        0,
        Vec::new(),
        true,
        Some("workspace contains .razor files; absence not verified".to_string()),
    ));
    assert_eq!(
        ScanUsagesStatus::UnverifiedAbsent,
        truncated_sibling_absent.status
    );
    assert!(!truncated_sibling_absent.completion.is_complete());
    assert!(
        truncated_sibling_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::CandidateFilesTruncated)
    );
    assert!(
        truncated_sibling_absent
            .absence_caveats
            .contains(&ScanUsagesAbsenceCaveat::ReferenceOnlySiblings)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18371: a source failure remains visible alongside a capped scan"
)]
fn scan_usages_cap_with_source_failure_preserves_note() {
    use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;
    use brokk_bifrost_core::analyzer::usages::outcome::{
        GraphUsageOutcome, SourceAcquisitionFailure,
    };
    use std::collections::BTreeSet;
    let target = CodeUnit::new(
        brokk_bifrost_core::analyzer::ProjectFile::new(std::env::temp_dir(), "target.rs"),
        CodeUnitType::Function,
        "pkg",
        "target",
    );
    let outcome = GraphUsageOutcome::source_incomplete(
        &target,
        FuzzyResult::TooManyCallsites {
            short_name: "target".into(),
            total_callsites: 9,
            limit: 3,
            sample_hits: BTreeSet::new(),
        },
        vec![SourceAcquisitionFailure {
            file: target.source().clone(),
            detail: "source failure".into(),
        }],
    );
    let GraphUsageOutcome::SourceIncomplete { result, .. } = outcome else {
        panic!("expected incomplete");
    };
    let (cap, note) = crate::searchtools::scan_usages::incomplete_cap_and_note(&result);
    let cap = cap.expect("cap");
    let state = SymbolUsageRenderState::partial_summary(
        "target".into(),
        None,
        cap.total_callsites,
        false,
        0,
        vec![usage_row("caller.rs", 1)],
        0,
        Vec::new(),
        note,
        None,
        Vec::new(),
        false,
    );
    let entry = classify_scan_usages_entry(&ScanUsagesWorkEntry::TooManyCallsites {
        request: scan_usage_request("target"),
        state,
        short_name: "target".into(),
        total_callsites: cap.total_callsites,
        limit: cap.limit,
        target_is_method: false,
        candidate_files_sample: None,
    });
    assert_eq!(entry.status, ScanUsagesStatus::TooManyCallsites);
    assert_eq!(
        entry.completion.incomplete_reason(),
        Some(ScanUsagesIncompleteReason::Callsites)
    );
    assert_eq!((entry.total_callsites, entry.limit), (Some(9), Some(3)));
    assert!(
        entry
            .notes
            .iter()
            .any(|note| note.contains("post_admission_source_unavailable")
                && note.contains("source failure")),
        "{entry:#?}"
    );
}

#[test]
fn scan_usages_classifies_callsite_cap_and_graph_failure_rows() {
    let too_many = classify_scan_usages_entry(&ScanUsagesWorkEntry::TooManyCallsites {
        request: scan_usage_request("target"),
        state: SymbolUsageRenderState::partial_summary(
            "target".to_string(),
            None,
            1001,
            false,
            0,
            vec![usage_row("caller.rs", 1)],
            0,
            Vec::new(),
            None,
            None,
            Vec::new(),
            false,
        ),
        short_name: "target".to_string(),
        total_callsites: 1001,
        limit: 1000,
        candidate_files_sample: None,
        target_is_method: false,
    });
    assert_eq!(ScanUsagesStatus::TooManyCallsites, too_many.status);
    assert!(!too_many.completion.is_complete());
    assert_eq!(
        Some(ScanUsagesIncompleteReason::Callsites),
        too_many.completion.incomplete_reason()
    );
    assert_eq!(Some(1001), too_many.total_callsites);

    let failure = classify_scan_usages_entry(&ScanUsagesWorkEntry::Failure {
        request: scan_usage_request("target"),
        failure: UsageFailureInfo {
            symbol: "target".to_string(),
            fq_name: "target".to_string(),
            reason_kind: "no_graph_seed".to_string(),
            reason: "no graph seed".to_string(),
            candidate_files_truncated: true,
            candidate_files_sample: None,
            hint: None,
        },
        incomplete_reason: Some(ScanUsagesIncompleteReason::CandidateFiles),
    });
    assert_eq!(ScanUsagesStatus::Failure, failure.status);
    assert!(!failure.completion.is_complete());
    assert_eq!(Some("no_graph_seed"), failure.reason_kind.as_deref());
}

#[brokk_bifrost_test_macros::hardwon(
    "#1228: Uses a zero source-byte budget on a real Rust location scan and ensures an unscanned target is partial, not verified absent"
)]
#[test]
fn issue_1228_source_budget_never_reports_verified_absence() {
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "lib.rs")
        .write("pub fn target() {}\npub fn caller() { target(); }\n")
        .unwrap();
    let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
    let context = ScanUsagesExecutionContext::with_limits(
        brokk_bifrost_core::cancellation::CancellationToken::default(),
        1_000,
        10_000,
        0,
        1_000,
    );

    let scope = AnalyzerQueryScope::new(&analyzer);
    let token = scope.token();
    let result = scan_usages_by_location_with_context(
        &analyzer,
        token,
        ScanUsagesByLocationParams {
            targets: vec![ScanUsagesTarget {
                path: "lib.rs".to_string(),
                line: 1,
                column: None,
                symbol: None,
            }],
            include_tests: true,
            paths: None,
            include_same_owner: true,
        },
        &context,
    );

    assert!(result.summary.partial, "{result:#?}");
    assert_eq!(result.summary.verified_absent, 0, "{result:#?}");
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(!result.results[0].completion.is_complete(), "{result:#?}");
    assert_eq!(
        result.results[0].completion.incomplete_reason(),
        Some(ScanUsagesIncompleteReason::SourceBytes),
        "{result:#?}"
    );
    assert_ne!(
        result.results[0].status,
        ScanUsagesStatus::VerifiedAbsent,
        "{result:#?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#3041: Exercises C label lookup with zero source budget and a one-callsite cap, verifying the distinct failure and TooManyCallsites outcomes"
)]
#[test]
fn issue_3041_c_label_usage_respects_source_and_callsite_budgets() {
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    let source = "void f(void) { goto end; goto end; end: return; }\n";
    let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("labels.c", source)]);
    let label_column = source.rfind("end:").expect("label") + 1;
    let params = || ScanUsagesByLocationParams {
        targets: vec![ScanUsagesTarget {
            path: "labels.c".to_string(),
            line: 1,
            column: Some(label_column),
            symbol: None,
        }],
        include_tests: true,
        paths: None,
        include_same_owner: true,
    };

    let source_budget = ScanUsagesExecutionContext::with_limits(
        brokk_bifrost_core::cancellation::CancellationToken::default(),
        1_000,
        10_000,
        0,
        1_000,
    );
    let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
    let result = scan_usages_by_location_with_context(
        fixture.analyzer.analyzer(),
        scope.token(),
        params(),
        &source_budget,
    );
    assert!(result.summary.partial, "{result:#?}");
    assert_eq!(result.results[0].status, ScanUsagesStatus::Failure);
    assert_eq!(
        result.results[0].completion.incomplete_reason(),
        Some(ScanUsagesIncompleteReason::SourceBytes),
        "{result:#?}"
    );
    drop(scope);

    let callsite_budget = ScanUsagesExecutionContext::with_limits(
        brokk_bifrost_core::cancellation::CancellationToken::default(),
        1_000,
        10_000,
        usize::MAX,
        1,
    );
    let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
    let result = scan_usages_by_location_with_context(
        fixture.analyzer.analyzer(),
        scope.token(),
        params(),
        &callsite_budget,
    );
    assert!(result.summary.partial, "{result:#?}");
    assert_eq!(
        result.results[0].status,
        ScanUsagesStatus::TooManyCallsites,
        "{result:#?}"
    );
    assert_eq!(result.results[0].total_callsites, Some(2));
    assert_eq!(result.results[0].limit, Some(1));
}

#[brokk_bifrost_test_macros::hardwon(
    "#1228: Uses a zero wall-clock budget on a Rust scan and checks explicit time-budget diagnostics and serialized reason without claiming absence"
)]
#[test]
fn issue_1228_time_budget_is_explicit_and_never_reports_verified_absence() {
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "lib.rs")
        .write("pub fn target() {}\npub fn caller() { target(); }\n")
        .unwrap();
    let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
    let context = ScanUsagesExecutionContext::with_limits(
        brokk_bifrost_core::cancellation::CancellationToken::default().with_timeout(Duration::ZERO),
        1_000,
        10_000,
        usize::MAX,
        1_000,
    );

    let scope = AnalyzerQueryScope::new(&analyzer);
    let token = scope.token();
    let result = scan_usages_by_location_with_context(
        &analyzer,
        token,
        ScanUsagesByLocationParams {
            targets: vec![ScanUsagesTarget {
                path: "lib.rs".to_string(),
                line: 1,
                column: None,
                symbol: None,
            }],
            include_tests: true,
            paths: None,
            include_same_owner: true,
        },
        &context,
    );

    assert!(result.summary.partial, "{result:#?}");
    assert_eq!(result.summary.verified_absent, 0, "{result:#?}");
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(!result.results[0].completion.is_complete(), "{result:#?}");
    assert_eq!(
        result.results[0].completion.incomplete_reason(),
        Some(ScanUsagesIncompleteReason::TimeBudget),
        "{result:#?}"
    );
    assert_eq!(
        result.results[0].reason_kind.as_deref(),
        Some("time_budget"),
        "{result:#?}"
    );
    assert_ne!(
        result.results[0].status,
        ScanUsagesStatus::VerifiedAbsent,
        "{result:#?}"
    );
    let json = serde_json::to_value(&result).unwrap();
    assert_eq!(json["results"][0]["incomplete_reason"], "time_budget");
    assert_eq!(json["results"][0]["reason_kind"], "time_budget");
}

#[test]
fn issue_1228_symbol_lookup_batches_have_count_and_byte_limits() {
    let too_many = serde_json::json!({
        "symbols": vec!["symbol"; super::SYMBOL_LOOKUP_MAX_SYMBOLS + 1]
    });
    let error = serde_json::from_value::<SymbolLookupParams>(too_many)
        .expect_err("oversized symbol batch must be rejected");
    assert!(error.to_string().contains("at most"), "{error}");

    let oversized_symbol = serde_json::json!({
        "symbols": ["x".repeat(super::SYMBOL_LOOKUP_MAX_SYMBOL_BYTES + 1)]
    });
    let error = serde_json::from_value::<SymbolLookupParams>(oversized_symbol)
        .expect_err("oversized symbol selector must be rejected");
    assert!(error.to_string().contains("each symbol"), "{error}");
}

#[brokk_bifrost_test_macros::hardwon(
    "#1228: Runs location navigation through Rust resolution with a controlled cancellation point and verifies cancellation reaches the result diagnostics"
)]
#[test]
fn issue_1228_navigation_cancellation_reaches_rust_resolution() {
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "lib.rs")
        .write("pub fn target() {}\npub fn caller() { target(); }\n")
        .unwrap();
    let analyzer = RustAnalyzer::from_project(TestProject::new(root, Language::Rust));
    let cancellation =
        brokk_bifrost_core::cancellation::CancellationToken::cancel_after_checks_for_test(5);

    let result = crate::searchtools::navigation::get_definitions_by_location_with_cancellation(
        &analyzer,
        crate::searchtools::navigation::GetDefinitionParams {
            references: vec![crate::searchtools::navigation::DefinitionReferenceQuery {
                path: "lib.rs".to_string(),
                line: Some(2),
                column: Some(19),
            }],
        },
        Some(&cancellation),
    );

    assert!(cancellation.is_cancelled());
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(
        result.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "cancelled"),
        "{result:#?}"
    );
}

/// A Python module of generated decoders, each reading the module-level
/// `DecoderError` in a handler. Positioned imports, a `global` directive per
/// function, loops and calls on unknown values all grow with the module, so
/// per-reference work proportional to the module shows. A star import would
/// leave the module attribute space open and skip the initialization walk.
struct DecoderModule {
    _temp: tempfile::TempDir,
    analyzer: brokk_bifrost_python_analysis::analyzer::python::PythonAnalyzer,
    class_line: usize,
    /// One `DecoderError` reference per function. Each request resolves a
    /// fresh one, so no answer from an earlier request stands in for the walk.
    sites: std::vec::IntoIter<(usize, usize)>,
}

impl DecoderModule {
    fn new(functions: usize) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut source = String::new();
        for index in 0..functions {
            source.push_str(&format!("import json as json_{index}\n"));
        }
        source.push_str("counter = 0\n");
        let class_line = source.lines().count() + 1;
        source.push_str("class DecoderError(ValueError):\n    pass\n\n");
        let mut sites = Vec::new();
        for index in 0..functions {
            let next = (index + 1) % functions;
            source.push_str(&format!(
                "def decode_{index}(value):\n    global counter\n    total = counter\n    \
                 for item in value:\n        try:\n            return decode_{next}(value(item))\n"
            ));
            sites.push((source.lines().count() + 1, "        except ".len() + 1));
            source.push_str(&format!(
                "        except DecoderError as error:\n            return json_{index}.dumps(error)\n\n"
            ));
        }
        ProjectFile::new(root.clone(), "decoders.py")
            .write(&source)
            .unwrap();
        let analyzer =
            brokk_bifrost_python_analysis::analyzer::python::PythonAnalyzer::from_project(
                brokk_bifrost_core::analyzer::project::TestProject::new(root, Language::Python),
            );
        Self {
            _temp: temp,
            analyzer,
            class_line,
            sites: sites.into_iter(),
        }
    }

    fn resolve(
        &mut self,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> crate::searchtools::navigation::GetDefinitionResult {
        let (line, column) = self.sites.next().expect("a fresh reference per request");
        crate::searchtools::navigation::get_definitions_by_location_with_cancellation(
            &self.analyzer,
            crate::searchtools::navigation::GetDefinitionParams {
                references: vec![crate::searchtools::navigation::DefinitionReferenceQuery {
                    path: "decoders.py".to_string(),
                    line: Some(line),
                    column: Some(column),
                }],
            },
            cancellation,
        )
    }

    fn resolved(&self, result: &crate::searchtools::navigation::GetDefinitionResult) -> bool {
        result.results.len() == 1
            && result.results[0].definitions.iter().any(|definition| {
                definition.name == "DecoderError" && definition.start_line == self.class_line
            })
    }
}

/// Resolving one Python reference inside a function selects a binding at every
/// reference of its module to order module initialization. That walk scanned
/// the module's rows for each reference: 17 s for one reference in a 1.67 MB
/// generated module. Count its work, the rows its lookups inspect and the
/// edges it adds, at three sizes; a per-reference scan quadruples either.
#[brokk_bifrost_test_macros::hardwon(
    "#14593: the Python initialization walk scanned the module per reference, 17 s per lookup"
)]
#[test]
fn python_initialization_walk_stays_near_linear_in_module_size() {
    use brokk_bifrost_store::analyzer::store::python_binding_rows::{
        share_initialization_walks_for_test, take_initialization_edges_for_test,
        take_initialization_references_visited_for_test, take_lookup_steps_for_test,
    };
    // Measure the walk itself: every request walks the module.
    share_initialization_walks_for_test(false);
    const SIZES: [usize; 3] = [128, 256, 512];
    let work = SIZES.map(|functions| {
        let mut module = DecoderModule::new(functions);
        let warm = module.resolve(None);
        assert!(module.resolved(&warm), "{warm:#?}");
        take_lookup_steps_for_test();
        take_initialization_edges_for_test();
        take_initialization_references_visited_for_test();
        let measured = module.resolve(None);
        assert!(module.resolved(&measured), "{measured:#?}");
        let visited = take_initialization_references_visited_for_test();
        assert!(
            visited > functions,
            "the walk visits every reference: {visited}"
        );
        (
            visited,
            take_lookup_steps_for_test(),
            take_initialization_edges_for_test(),
        )
    });
    for pair in work.windows(2) {
        let (
            (smaller_references, smaller_steps, smaller_edges),
            (larger_references, larger_steps, larger_edges),
        ) = (pair[0], pair[1]);
        assert!(10 * larger_references >= 19 * smaller_references);
        // Bound each kind of work on its own, so one cannot mask the other.
        assert!(smaller_edges > 0, "the fixture must build edges: {work:?}");
        for (smaller, larger, kind) in [
            (smaller_steps, larger_steps, "lookup steps"),
            (smaller_edges, larger_edges, "edges"),
        ] {
            assert!(
                larger as f64 <= 2.5 * smaller as f64,
                "doubling the module should keep the initialization walk's {kind} near linear: \
                 (references, lookup steps, edges) per size {work:?}"
            );
        }
    }
}

/// A cancellation that lands inside the initialization walk must end it at the
/// next reference, not after the rest of the module, and must leave nothing
/// for a later request.
#[brokk_bifrost_test_macros::hardwon(
    "#14607: the Python initialization walk ignored cancellation for the rest of a large module"
)]
#[test]
fn python_initialization_walk_stops_where_cancellation_lands() {
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store::analyzer::store::python_binding_rows::{
        share_initialization_walks_for_test,
        take_initialization_references_visited_for_test as take_visited,
    };

    // Every request walks the module, so a search over budgets can meet the walk.
    share_initialization_walks_for_test(false);
    let mut module = DecoderModule::new(200);
    let warm = module.resolve(None);
    assert!(module.resolved(&warm), "{warm:#?}");
    take_visited();
    let complete = module.resolve(None);
    assert!(module.resolved(&complete), "{complete:#?}");
    let total = take_visited();
    assert!(total > 200, "the walk visits every reference: {total}");

    // The smallest check budget whose cancellation reaches the walk.
    let (mut reaches_walk, mut before_walk) = (1usize << 16, 0usize);
    module.resolve(Some(&CancellationToken::cancel_after_checks_for_test(
        reaches_walk,
    )));
    assert!(
        take_visited() > 0,
        "the check budget must reach the initialization walk"
    );
    while reaches_walk - before_walk > 1 {
        let checks = before_walk + (reaches_walk - before_walk) / 2;
        module.resolve(Some(&CancellationToken::cancel_after_checks_for_test(
            checks,
        )));
        if take_visited() > 0 {
            reaches_walk = checks;
        } else {
            before_walk = checks;
        }
    }
    // References differ slightly in the checks before the walk, so step the
    // budget up until this reference's walk is entered.
    let (cancellation, stopped, visited) = (reaches_walk..reaches_walk + 64)
        .find_map(|checks| {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let stopped = module.resolve(Some(&cancellation));
            let visited = take_visited();
            (visited > 0).then_some((cancellation, stopped, visited))
        })
        .expect("a budget near the first one that reached the walk reaches it again");
    assert!(cancellation.cancel_after_checks_tripped_for_test());
    assert!(
        visited > 0 && visited < total / 2,
        "the walk must stop at the reference where cancellation lands: \
         visited {visited} of {total} at {reaches_walk} checks"
    );
    assert!(
        stopped.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "cancelled"),
        "{stopped:#?}"
    );

    // With sharing on, a cancelled walk leaves nothing behind: the next
    // request walks the whole module, and only that complete walk is kept.
    share_initialization_walks_for_test(true);
    let cancelled = module.resolve(Some(&CancellationToken::cancel_after_checks_for_test(
        reaches_walk,
    )));
    let partial = take_visited();
    assert!(partial < total, "{partial} of {total}: {cancelled:#?}");
    for (expected, message) in [
        (total, "no cancelled walk is kept"),
        (0, "a complete walk serves later requests"),
    ] {
        let after = module.resolve(None);
        assert!(module.resolved(&after), "{after:#?}");
        assert_eq!(take_visited(), expected, "{message}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22216: unavailable navigation must not be resolved by an overlay"
)]
fn terminal_navigation_status_cannot_be_resolved_by_semantic_overlay() {
    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCoordinate;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationControl;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationEvidence;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationRequest;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelControlAction;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelControlScope;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelPackSelector;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelRuntimeLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelRuntimeOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SessionPackSource;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SessionPackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::acquire_active_semantic_models;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationLookupOutcome;

    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_analysis::navigation::NavigationOperation;

    let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
        Language::Go,
        &[
            ("go.mod", "module example.com/app\n"),
            ("main.go", "package main\n\nfunc main() {}\n"),
        ],
    );
    let source = serde_json::to_vec(&serde_json::json!({
        "schema_version": 2,
        "pack_id": "fixture.navigation-terminal-rendering",
        "version": "1.0.0",
        "producer": { "name": "navigation-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go-module",
        "compatibility": { "bifrost": "*", "toolchains": [] },
        "provenance": { "source": "fixture" },
        "license": "NOASSERTION",
        "completeness": "complete",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "declarations.fixture.navigation-terminal-rendering",
            "activation": [{ "module": { "name": "example.com/mod" } }],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": "type.fixture.navigation-terminal-rendering",
                    "name": "example.com/mod.External",
                    "type_kind": "struct",
                    "visibility": "public",
                    "locator": {
                        "kind": "artifact",
                        "path": "api.go",
                        "symbol": "example.com/mod.External"
                    }
                }],
                "members": [],
                "relations": []
            }
        }]
    }))
    .expect("serialize semantic-model fixture");
    let pack = compile_source(SourceFormat::Json, &source, &CompilerOptions::default())
        .unwrap_or_else(|diagnostics| {
            panic!("semantic-model fixture must compile: {diagnostics:#?}")
        });
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("open semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "fixture.navigation-terminal-rendering".to_owned(),
            },
        )
        .expect("register semantic-model fixture");
    let request = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .expect("crate version parses"),
        evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "go".to_owned(),
            ecosystem: "go-module".to_owned(),
            package: None,
            module: Some(CatalogCoordinate {
                name: "example.com/mod".to_owned(),
                version: None,
            }),
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        controls: vec![SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action: SemanticModelControlAction::Enable,
            selector: SemanticModelPackSelector {
                pack_id: "fixture.navigation-terminal-rendering".to_owned(),
                version: None,
                manifest_digest: None,
            },
        }],
        limits: SemanticModelRuntimeLimits::default(),
    };
    let SemanticModelRuntimeOutcome::Ready { .. } = acquire_active_semantic_models(
        fixture.analyzer.analyzer(),
        &catalog,
        None,
        &request,
        &brokk_bifrost_core::cancellation::CancellationToken::new(),
    ) else {
        panic!("semantic-model fixture must activate");
    };
    assert!(
        fixture
            .analyzer
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .is_some()
    );

    let file = ProjectFile::new(fixture.project_root(), "main.go");
    let outcome = NavigationLookupOutcome {
        modeled_definitions: Vec::new(),
        evidence: Default::default(),
        status: DefinitionLookupStatus::Cancelled,
        reference: Some(ResolvedReferenceSite {
            path: "main.go".to_owned(),
            text: "example.com/mod.External".to_owned(),
            range: Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 0,
                end_line: 0,
            },
            focus_start_byte: 0,
            focus_end_byte: 1,
        }),
        targets: Vec::new(),
        lexical_definition: None,
        diagnostics: Vec::new(),
        structure_unavailable: false,
        unproven_link_unit: false,
        truncated: false,
    };
    let scope = AnalyzerQueryScope::new(fixture.analyzer.analyzer());
    let mut render_cache = DefinitionCandidateRenderCache::default();
    for (status, expected) in [
        (DefinitionLookupStatus::Cancelled, "cancelled"),
        (DefinitionLookupStatus::Unavailable, "unavailable"),
    ] {
        let mut outcome = outcome.clone();
        outcome.status = status;
        let result = crate::searchtools::navigation::render_definition_lookup(
            fixture.analyzer.analyzer(),
            scope.token(),
            crate::searchtools::navigation::DefinitionReferenceQuery {
                path: "main.go".to_owned(),
                line: None,
                column: None,
            },
            &file,
            outcome,
            NavigationOperation::Definition,
            &mut render_cache,
        );

        assert_eq!(result.status, expected, "{result:#?}");
        assert!(result.definitions.is_empty(), "{result:#?}");
        assert!(!result.completion.is_complete(), "{result:#?}");
    }

    // The analyzer does not hold this file, so its structure cannot show
    // whether the raw name is called with a receiver (#22346).
    let unread = ProjectFile::new(fixture.project_root(), "unread.go");
    let mut raw_name = outcome;
    raw_name.status = DefinitionLookupStatus::NoDefinition;
    let site = raw_name.reference.as_mut().expect("fixture reference");
    site.path = "unread.go".to_owned();
    site.text = "External".to_owned();
    let result = crate::searchtools::navigation::render_definition_lookup(
        fixture.analyzer.analyzer(),
        scope.token(),
        crate::searchtools::navigation::DefinitionReferenceQuery {
            path: "unread.go".to_owned(),
            line: None,
            column: None,
        },
        &unread,
        raw_name,
        NavigationOperation::Definition,
        &mut render_cache,
    );
    assert_eq!(result.status, "incomplete", "{result:#?}");
    assert!(result.definitions.is_empty(), "{result:#?}");
    assert!(!result.completion.is_complete(), "{result:#?}");
}

/// A refusal must never read as a proved absence. `complete: true` with no
/// `incomplete_reason` is the shape a consumer reads as "the resolver looked
/// and there is nothing there", so a status that says the resolver produced no
/// answer has to carry a reason even when the diagnostic kind that carried the
/// refusal is outside the public vocabulary.
#[test]
fn a_refusing_definition_status_is_never_reported_as_complete() {
    use crate::searchtools::selectors::DefinitionLookupIncompleteReason;

    let unknown_kind = [crate::searchtools::selectors::DefinitionDiagnostic {
        claim: None,
        kind: "a_resolver_specific_refusal".to_string(),
        message: "the selected caller profile is not supported".to_string(),
    }];
    for (status, expected) in [
        (
            "unavailable",
            DefinitionLookupIncompleteReason::StructureUnavailable,
        ),
        (
            "incomplete",
            DefinitionLookupIncompleteReason::StructureUnavailable,
        ),
        ("cancelled", DefinitionLookupIncompleteReason::Cancelled),
        (
            "exceeded_budget",
            DefinitionLookupIncompleteReason::ResolutionBudget,
        ),
    ] {
        assert_eq!(
            crate::searchtools::definitions::definition_result_completion(status, &unknown_kind),
            crate::searchtools::Completion::incomplete(expected),
            "{status}"
        );
    }

    // An answer about the request itself stays complete: the tool did finish.
    for status in ["resolved", "no_definition", "not_found", "invalid_location"] {
        assert_eq!(
            crate::searchtools::definitions::definition_result_completion(status, &[]),
            crate::searchtools::Completion::COMPLETE,
            "{status}"
        );
    }

    // A diagnostic the vocabulary knows still names the more specific reason.
    let cancelled = [crate::searchtools::selectors::DefinitionDiagnostic {
        claim: None,
        kind: "cancelled".to_string(),
        message: "resolution was cancelled".to_string(),
    }];
    assert_eq!(
        crate::searchtools::definitions::definition_result_completion("unavailable", &cancelled),
        crate::searchtools::Completion::incomplete(DefinitionLookupIncompleteReason::Cancelled)
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#1228: Retains the ignored #1228 live Rust navigation witness, which compares uncancelled MCP semantics with direct results across imports, calls, fields, macros, and associated types"
)]
#[test]
#[ignore = "finds real bugs: six of twelve definition queries fail for reasons measured to be independent of the qualified type (removing only the `<Service as Runner>::Output` line and its row reproduces the same six): `no_indexed_definition` for the aliased import, the glob import, the trait-receiver method and the `Service` type annotation, and `incomplete_binding` for `Service::new` and `crate::api::helper`. The projection member `Output` additionally has no declaration at all, because trait and inherent impl associated types are skipped as `UnsupportedMemberScope`. The qualified-type poison itself is fixed: the head lowers as ordinary type references and the member as a qualified reference carrying a type-shaped `UnsupportedTypeSyntax` gap, with no `MalformedSyntax` recorded for valid syntax. Measured 2026-09-12 on lane B R2.B Rust reference lowering"]
fn issue_1228_uncancelled_mcp_rust_navigation_matches_direct_semantics() {
    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    fn query_at(
        source: &str,
        path: &str,
        snippet: &str,
        focus: &str,
    ) -> crate::searchtools::navigation::DefinitionReferenceQuery {
        let snippet_start = source
            .find(snippet)
            .unwrap_or_else(|| panic!("missing `{snippet}`"));
        let focus_start = snippet
            .find(focus)
            .unwrap_or_else(|| panic!("missing `{focus}` in `{snippet}`"));
        let byte = snippet_start + focus_start;
        let line_start = source[..byte].rfind('\n').map_or(0, |newline| newline + 1);
        crate::searchtools::navigation::DefinitionReferenceQuery {
            path: path.to_string(),
            line: Some(
                source[..byte]
                    .bytes()
                    .filter(|value| *value == b'\n')
                    .count()
                    + 1,
            ),
            column: Some(byte - line_start + 1),
        }
    }

    let main = r#"
use crate::api::{helper as aliased_helper, Runner, Service};
use crate::prelude::*;

macro_rules! local_macro {
    () => {};
}

fn same_file() {}

struct Local {
    field: i32,
}

impl Local {
    fn associated() {}

    fn exercise(&self) {
        Self::associated();
        let _ = self.field;
    }
}

fn caller(service: Service, local: Local) {
    same_file();
    aliased_helper();
    globbed();
    Service::new();
    service.run();
    let _: Service = Service::new();
    crate::api::helper();
    let _ = local.field;
    local_macro!();
    let shadowed = 1;
    let _ = shadowed;
}

type ResultType = <Service as Runner>::Output;
"#;
    let fixture = AnalyzerFixture::new_for_language(
        Language::Rust,
        &[
            (
                "src/lib.rs",
                "pub mod api;\npub mod prelude;\npub mod main;\n",
            ),
            (
                "src/api.rs",
                r#"
pub trait Runner {
    type Output;
    fn run(&self);
}

pub struct Service {
    pub value: i32,
}

impl Runner for Service {
    type Output = i32;
    fn run(&self) {}
}

impl Service {
    pub fn new() -> Self {
        Self { value: 0 }
    }
}

pub fn helper( token: QueryToken<'_>) {}
"#,
            ),
            ("src/prelude.rs", "pub fn globbed() {}\n"),
            ("src/main.rs", main),
        ],
    );
    let analyzer = fixture.analyzer.analyzer();
    let references = vec![
        (
            "same-file call",
            query_at(main, "src/main.rs", "same_file();", "same_file"),
            "resolved",
            None::<&str>,
        ),
        (
            "aliased import",
            query_at(main, "src/main.rs", "aliased_helper();", "aliased_helper"),
            "resolved",
            None,
        ),
        // `use crate::prelude::*;` reaching `pub fn globbed` in the
        // `pub mod prelude;` submodule. This expected `no_definition` while
        // `is_module_export_candidate` dropped every submodule free function
        // from the export index, so glob expansion had no name to find; #1341
        // restored the candidate and it now resolves to prelude.globbed.
        (
            "glob import",
            query_at(main, "src/main.rs", "globbed();", "globbed"),
            "resolved",
            None,
        ),
        (
            "scoped constructor",
            query_at(main, "src/main.rs", "Service::new();", "new"),
            "resolved",
            None,
        ),
        (
            "trait receiver method",
            query_at(main, "src/main.rs", "service.run();", "run"),
            "resolved",
            None,
        ),
        (
            "type reference",
            query_at(
                main,
                "src/main.rs",
                "let _: Service = Service::new();",
                "Service",
            ),
            "resolved",
            None,
        ),
        (
            "crate scoped call",
            query_at(main, "src/main.rs", "crate::api::helper();", "helper"),
            "resolved",
            None,
        ),
        (
            "field",
            query_at(main, "src/main.rs", "let _ = local.field;", "field"),
            "resolved",
            None,
        ),
        (
            "Self associated call",
            query_at(main, "src/main.rs", "Self::associated();", "associated"),
            "resolved",
            None,
        ),
        (
            "macro",
            query_at(main, "src/main.rs", "local_macro!();", "local_macro"),
            "resolved",
            None,
        ),
        // A shadowed read resolves lexically to the `let` binder (#1569), so
        // it reports a resolved local-variable candidate rather than a
        // `local_binding` diagnostic.
        (
            "local binding",
            query_at(main, "src/main.rs", "let _ = shadowed;", "shadowed"),
            "resolved",
            None,
        ),
        (
            "associated type",
            query_at(main, "src/main.rs", "<Service as Runner>::Output", "Output"),
            "resolved",
            None,
        ),
    ];
    let params = crate::searchtools::navigation::GetDefinitionParams {
        references: references
            .iter()
            .map(|(_, query, _, _)| query.clone())
            .collect(),
    };
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();

    let direct_definitions =
        crate::searchtools::navigation::get_definitions_by_location(analyzer, params.clone());
    let cancellable_definitions =
        crate::searchtools::navigation::get_definitions_by_location_with_cancellation(
            analyzer,
            params.clone(),
            Some(&cancellation),
        );
    assert_eq!(
        serde_json::to_value(&direct_definitions).unwrap(),
        serde_json::to_value(&cancellable_definitions).unwrap(),
        "an uncancelled MCP token must not select reduced Rust definition semantics"
    );

    let direct_declarations =
        crate::searchtools::navigation::get_declarations_by_location(analyzer, params.clone());
    let cancellable_declarations =
        crate::searchtools::navigation::get_declarations_by_location_with_cancellation(
            analyzer,
            params,
            Some(&cancellation),
        );
    assert_eq!(
        serde_json::to_value(&direct_declarations).unwrap(),
        serde_json::to_value(&cancellable_declarations).unwrap(),
        "an uncancelled MCP token must not select reduced Rust declaration semantics"
    );

    let mut expectation_failures = Vec::new();
    for ((label, _, expected_status, expected_diagnostic), result) in
        references.iter().zip(&direct_definitions.results)
    {
        if result.status != *expected_status {
            expectation_failures.push(format!(
                "{label}: expected status {expected_status}, got {}",
                result.status
            ));
        }
        if *expected_status == "resolved" && result.definitions.is_empty() {
            expectation_failures.push(format!("{label}: resolved without a definition"));
        }
        if let Some(expected_diagnostic) = expected_diagnostic
            && !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == *expected_diagnostic)
        {
            expectation_failures.push(format!("{label}: missing diagnostic {expected_diagnostic}"));
        }
    }
    assert!(
        expectation_failures.is_empty(),
        "{}\n{direct_definitions:#?}",
        expectation_failures.join("\n")
    );
    assert!(!cancellation.is_cancelled());
}

/// `count` distinct class declarations in one file, all reported by
/// `CountingAnalyzer::search_definitions` regardless of the pattern, so a test
/// controls the candidate count exactly.
fn widget_declarations(root: &Path, count: usize) -> Vec<CodeUnit> {
    let file = ProjectFile::new(root.to_path_buf(), "src/Widget.java");
    (0..count)
        .map(|index| {
            CodeUnit::new(
                file.clone(),
                CodeUnitType::Class,
                "app",
                format!("Widget{index}"),
            )
        })
        .collect()
}

fn widget_search_params(limit: usize) -> SearchSymbolsParams {
    SearchSymbolsParams {
        patterns: vec!["Widget".to_string()],
        include_tests: false,
        limit,
    }
}

#[test]
fn search_symbols_caches_only_proven_local_production_and_reports_cached_errors() {
    use brokk_bifrost_analysis::analyzer::{
        QueryReadIncomplete, SearchSymbolCandidate, SearchSymbolCandidates,
        SearchSymbolPatternBatch, SearchSymbolTestVerdict,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct VerdictAnalyzer {
        project: Arc<CountingProject>,
        candidates: Vec<SearchSymbolCandidate>,
        file_calls: Arc<Mutex<HashMap<ProjectFile, usize>>>,
        declaration_calls: Arc<AtomicUsize>,
        errors: Arc<Mutex<Vec<QueryReadIncomplete>>>,
    }
    impl CodeUnitIndex for VerdictAnalyzer {
        fn project(&self) -> &dyn Project {
            &*self.project
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Rust])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(std::iter::empty())
        }
        fn analyzed_files(&self) -> Vec<ProjectFile> {
            self.project.files.iter().cloned().collect()
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            BTreeSet::new()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            None
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            None
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            None
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            None
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            BTreeSet::new()
        }
    }
    impl IAnalyzer for VerdictAnalyzer {
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            self.clone()
        }
        fn update_all(&self) -> Self {
            self.clone()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<DeclarationInfo> {
            None
        }
        fn search_symbol_candidates(
            &self,
            _: &SearchSymbolPatternBatch,
            _: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> SearchSymbolCandidates {
            SearchSymbolCandidates::complete(self.candidates.clone(), self.candidates.len())
        }
        fn in_test_region(&self, unit: &CodeUnit) -> Result<bool, QueryReadIncomplete> {
            self.declaration_calls.fetch_add(1, Ordering::Relaxed);
            Ok(unit.short_name() == "unknown_test")
        }
        fn file_is_test_only(&self, file: &ProjectFile) -> Result<bool, QueryReadIncomplete> {
            *self
                .file_calls
                .lock()
                .unwrap()
                .entry(file.clone())
                .or_default() += 1;
            if file.rel_path() == Path::new("src/bad.rs") {
                Err(QueryReadIncomplete::StructureUnavailable(file.clone()))
            } else {
                Ok(false)
            }
        }
        fn record_query_incomplete(&self, reason: QueryReadIncomplete) {
            self.errors.lock().unwrap().push(reason);
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let paths = ["src/good.rs", "src/bad.rs", "src/unknown.rs"];
    let project = Arc::new(CountingProject::new(
        root.clone(),
        paths
            .iter()
            .map(|path| ProjectFile::new(root.clone(), *path))
            .collect(),
    ));
    let candidates = [
        (
            "src/good.rs",
            "good_a",
            SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
        ),
        (
            "src/good.rs",
            "good_b",
            SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
        ),
        (
            "src/bad.rs",
            "bad_a",
            SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
        ),
        (
            "src/bad.rs",
            "bad_b",
            SearchSymbolTestVerdict::LocalProductionNeedsFileCheck,
        ),
        (
            "src/unknown.rs",
            "unknown_keep",
            SearchSymbolTestVerdict::Unknown,
        ),
        (
            "src/unknown.rs",
            "unknown_test",
            SearchSymbolTestVerdict::Unknown,
        ),
    ]
    .into_iter()
    .map(|(path, name, test_verdict)| SearchSymbolCandidate {
        code_unit: CodeUnit::new(
            ProjectFile::new(root.clone(), path),
            CodeUnitType::Class,
            "app",
            name,
        ),
        primary_range: Some(Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        }),
        has_multiple_ranges: false,
        secondary_range: None,
        has_more_ranges: false,
        all_ranges_are_definitions: false,
        is_type_alias: false,
        test_verdict,
    })
    .collect();
    let analyzer = VerdictAnalyzer {
        project,
        candidates,
        file_calls: Default::default(),
        declaration_calls: Default::default(),
        errors: Default::default(),
    };
    let result = search_symbols_with_cap(&analyzer, widget_search_params(100), 100, None);
    let mut names = result
        .files
        .iter()
        .flat_map(|file| file.classes.iter())
        .map(|hit| hit.symbol.rsplit('.').next().unwrap().to_owned())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["good_a", "good_b", "unknown_keep"]);
    assert!(
        result.truncated,
        "cached failures must make the answer incomplete"
    );
    let calls = analyzer.file_calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[&ProjectFile::new(root.clone(), "src/good.rs")], 1);
    assert_eq!(calls[&ProjectFile::new(root, "src/bad.rs")], 1);
    assert_eq!(analyzer.declaration_calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        analyzer.errors.lock().unwrap().len(),
        2,
        "each skipped candidate records the cached error"
    );
}

#[test]
fn search_symbols_over_candidate_cap_skips_ranking_and_reports_the_totals() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let analyzer = CountingAnalyzer::new(root.clone(), &["src/Widget.java"])
        .with_search_definitions(widget_declarations(&root, 5));

    let result = search_symbols_with_cap(&analyzer, widget_search_params(100), 3, None);

    let too_many = result
        .too_many_matches
        .as_ref()
        .expect("five candidates over a cap of three must report the overload");
    assert_eq!(5, too_many.total_candidates);
    assert_eq!(3, too_many.cap);
    assert!(result.truncated);
    assert!(result.files.is_empty(), "{:?}", result.files);
    assert_eq!(0, result.total_files);

    let rendered = result.render_text(RenderOptions::default());
    assert!(rendered.contains('5'), "{rendered}");
    assert!(rendered.contains('3'), "{rendered}");
    assert!(rendered.contains("Widget"), "{rendered}");
    assert!(rendered.contains("more specific"), "{rendered}");
}

#[test]
fn search_symbols_under_candidate_cap_ranks_and_reports_files_as_before() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let analyzer = CountingAnalyzer::new(root.clone(), &["src/Widget.java"])
        .with_search_definitions(widget_declarations(&root, 5));

    let result = search_symbols_with_cap(&analyzer, widget_search_params(100), 10, None);

    assert!(result.too_many_matches.is_none());
    assert_eq!(1, result.total_files);
    assert_eq!(1, result.files.len(), "{:?}", result.files);
    assert_eq!(5, result.files[0].classes.len(), "{:?}", result.files[0]);
}

#[brokk_bifrost_test_macros::hardwon(
    "#10746: search_symbols prefetched display symbols once per (file, kind), 100 batches per request"
)]
#[test]
fn search_symbols_prefetches_display_names_across_files_and_kinds() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
    use brokk_bifrost_csharp_analysis::analyzer::csharp::CSharpAdapter;

    let fixture = InlineTestProject::with_language(Language::CSharp)
        .file(
            "A.cs",
            "namespace N { class WidgetA<T> { public void WidgetMethodA() {} } }",
        )
        .file(
            "B.cs",
            "namespace N { class WidgetB<T> { public void WidgetMethodB() {} } }",
        )
        .build();
    let analyzer = TreeSitterAnalyzer::new(fixture.project_arc(), CSharpAdapter::default());
    analyzer
        .test_hooks()
        .reset_definition_prefetch_batch_count_for_test();
    let result = search_symbols_with_cancellation(&analyzer, widget_search_params(100), None);
    assert_eq!(
        analyzer
            .test_hooks()
            .definition_prefetch_batch_count_for_test(),
        1
    );
    assert_eq!(result.files.len(), 2, "{result:?}");
    let mut names: Vec<_> = result
        .files
        .iter()
        .flat_map(|file| file.classes.iter().chain(&file.functions))
        .map(|hit| hit.symbol.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "N.WidgetA",
            "N.WidgetA.WidgetMethodA",
            "N.WidgetB",
            "N.WidgetB.WidgetMethodB"
        ]
    );
}

/// #3279: the issue's discovery request spelled its patterns as globs
/// (`*Capability*`, `*Language*`, ...), which are invalid regex -- a leading
/// repetition operator has nothing to repeat -- and compile dropped them
/// silently, so search_symbols answered "No files matched" on a workspace
/// full of matching symbols. The declarations here go through the real
/// store-backed candidate path, so the glob interpretation and its
/// required-literal prefilter are both exercised.
#[brokk_bifrost_test_macros::hardwon(
    "#3279: Fix regression #3279: leading-wildcard patterns are parsed as globs, return matching store-backed declarations, and do not become invalid regexes"
)]
#[test]
fn search_symbols_matches_leading_wildcard_patterns_as_globs() {
    use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), std::path::PathBuf::from("Capability.java"))
        .write(
            "public class LanguageRegistry {}\n\
             public class PolicyDefinition {}\n\
             public class Unrelated {}\n",
        )
        .unwrap();
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));

    let result = search_symbols_with_cancellation(
        &analyzer,
        SearchSymbolsParams {
            patterns: vec![
                "*Capability*".to_string(),
                "*Language*".to_string(),
                "*PolicyDefinition*".to_string(),
                "*Query*Domain*".to_string(),
            ],
            include_tests: true,
            limit: 100,
        },
        None,
    );

    assert!(
        result.invalid_patterns.is_empty(),
        "{:?}",
        result.invalid_patterns
    );
    assert!(result.too_many_matches.is_none());
    assert_eq!(1, result.total_files, "{result:?}");
    let classes = &result.files[0].classes;
    assert_eq!(2, classes.len(), "{classes:?}");
    let names: Vec<&str> = classes.iter().map(|hit| hit.symbol.as_str()).collect();
    assert!(
        names.iter().any(|name| name.contains("LanguageRegistry")),
        "{names:?}"
    );
    assert!(
        names.iter().any(|name| name.contains("PolicyDefinition")),
        "{names:?}"
    );
}

/// A pattern that is neither regex nor glob is a malformed request, and the
/// answer must say so instead of reporting the absence of symbols (#3279).
#[brokk_bifrost_test_macros::hardwon(
    "#3279: Checks a pattern that is neither valid regex nor glob is reported as invalid while another valid pattern still returns symbols"
)]
#[test]
fn search_symbols_reports_uninterpretable_patterns_instead_of_matching_nothing() {
    use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), std::path::PathBuf::from("Language.java"))
        .write("public class LanguageRegistry {}\n")
        .unwrap();
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));

    let result = search_symbols_with_cancellation(
        &analyzer,
        SearchSymbolsParams {
            patterns: vec!["foo(bar".to_string(), "Language".to_string()],
            include_tests: false,
            limit: 100,
        },
        None,
    );

    assert_eq!(result.invalid_patterns, vec!["foo(bar".to_string()]);
    assert_eq!(1, result.total_files, "{result:?}");
    let note = result
        .note
        .as_deref()
        .expect("the invalid pattern must be said");
    assert!(
        note.contains("could not be interpreted as regex or wildcard"),
        "{note}"
    );
    assert!(note.contains("`foo(bar`"), "{note}");
    let rendered = result.render_text(RenderOptions::default());
    assert!(rendered.contains("could not be interpreted"), "{rendered}");
}

/// #1775: boost's preprocessor limit headers write their preamble as null
/// directives (`# /* Copyright ... */`, bare `#`) and their bodies as spaced
/// directives (`# define BOOST_PP_BOOL_176 1`). Reading every `# ` line as a
/// comment ran the attached-comment walk from any one macro back to line 1, so
/// a one-line macro's `SourceBlock` reported `start_line: 1` and carried the
/// whole preamble as its text.
#[brokk_bifrost_test_macros::hardwon(
    "#1775: Fix regression #1775: C++ preprocessor directives stay outside macro source blocks while an actual null-directive comment remains attached"
)]
#[test]
fn issue_1775_cpp_directive_lines_do_not_join_a_macros_comment_block() {
    use brokk_bifrost_cpp_analysis::analyzer::cpp::CppAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    let source = "\
# /* Copyright (C) 2001
#  * Housemarque Oy
#  */
#
# ifndef GUARD_HPP
# define GUARD_HPP
#
# define BOOST_PP_BOOL_0 0
# define BOOST_PP_BOOL_1 1
# define BOOST_PP_BOOL_2 1

# /* Fast path toggle. */
# define BOOST_PP_FAST 1
#
# endif
";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), std::path::PathBuf::from("bool_limits.hpp"))
        .write(source)
        .unwrap();
    let analyzer = CppAnalyzer::from_project(TestProject::new(root, Language::Cpp));

    let block = |symbol: &str| {
        let result = get_symbol_sources(
            &analyzer,
            SymbolLookupParams {
                symbols: vec![symbol.to_string()],
            },
        );
        assert_eq!(1, result.sources.len(), "{symbol}: {result:#?}");
        result.sources.into_iter().next().unwrap()
    };
    // The block's text must be the file's own content over the lines it
    // reports -- the I1(c) contract the fuzzer checks.
    let lines: Vec<&str> = source.split_inclusive('\n').collect();
    let reported_lines = |block: &crate::searchtools::sources::SourceBlock| -> String {
        lines[block.start_line - 1..block.end_line].concat()
    };

    let bool_2 = block("BOOST_PP_BOOL_2");
    assert_eq!(
        "# define BOOST_PP_BOOL_2 1\n", bool_2.text,
        "a spaced `# define` above the macro is a directive, not its docstring: {bool_2:#?}"
    );
    assert_eq!(10, bool_2.start_line, "{bool_2:#?}");
    assert_eq!(reported_lines(&bool_2), bool_2.text, "{bool_2:#?}");

    // A null directive carrying nothing but comment text is still the macro's
    // attached comment, which is the idiom the preamble itself uses.
    let fast = block("BOOST_PP_FAST");
    assert_eq!(
        "# /* Fast path toggle. */\n# define BOOST_PP_FAST 1\n", fast.text,
        "{fast:#?}"
    );
    assert_eq!(12, fast.start_line, "{fast:#?}");
    assert_eq!(reported_lines(&fast), fast.text, "{fast:#?}");
}

#[test]
fn preferred_definition_stays_within_the_requested_overload_ranges() {
    use brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence;

    use brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole;
    let other_definition = Range {
        start_byte: 0,
        end_byte: 10,
        start_line: 0,
        end_line: 0,
    };
    let declaration = Range {
        start_byte: 20,
        end_byte: 30,
        start_line: 2,
        end_line: 2,
    };
    let definition = Range {
        start_byte: 40,
        end_byte: 50,
        start_line: 4,
        end_line: 4,
    };
    let occurrences = [
        DeclarationNavigationOccurrence {
            range: other_definition,
            role: DeclarationNavigationRole::Definition,
        },
        DeclarationNavigationOccurrence {
            range: declaration,
            role: DeclarationNavigationRole::Declaration,
        },
        DeclarationNavigationOccurrence {
            range: definition,
            role: DeclarationNavigationRole::Definition,
        },
    ];
    assert_eq!(
        crate::searchtools::primary_range_from_ranges(
            vec![declaration, definition],
            Some(&occurrences)
        ),
        Some(definition)
    );
    assert_eq!(
        crate::searchtools::primary_range_from_ranges(vec![declaration], Some(&occurrences)),
        Some(declaration)
    );
}

/// Cost pin for #2880: a module target's outline must ask the index for the
/// module's own name, not scan and hydrate every declaration in the workspace.
///
/// The behavior the seek has to keep is the multi-file answer. A Java package
/// is declared once per file in it, and the outline lists every defining file,
/// which is why `definitions` cannot answer this: its definition ordering
/// keeps one module per name on purpose.
#[brokk_bifrost_test_macros::hardwon(
    "#2880: Checks a Java package outline lists all three defining files through indexed lookup without hydrating the workspace declaration inventory"
)]
#[test]
fn module_outline_lists_defining_files_without_a_workspace_declaration_scan() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "src/main/java/org/example/Alpha.java",
            "package org.example;\nclass Alpha {}\n",
        )
        .file(
            "src/main/java/org/example/Beta.java",
            "package org.example;\nclass Beta {}\n",
        )
        .file(
            "src/main/java/org/example/Gamma.java",
            "package org.example;\nclass Gamma {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    analyzer
        .test_hooks()
        .reset_full_declaration_scan_count_for_test();

    let result = get_symbol_sources(
        analyzer,
        SymbolLookupParams {
            symbols: vec!["org.example".to_string()],
        },
    );

    let paths: Vec<&str> = result
        .sources
        .iter()
        .map(|block| block.path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "src/main/java/org/example/Alpha.java",
            "src/main/java/org/example/Beta.java",
            "src/main/java/org/example/Gamma.java",
        ],
        "{result:#?}"
    );
    assert!(
        result
            .sources
            .iter()
            .all(|block| block.presentation.as_deref() == Some("file_listing")),
        "{result:#?}"
    );
    assert_eq!(
        analyzer.test_hooks().full_declaration_scan_count_for_test(),
        0,
        "the module outline must resolve its defining files by name, not by scanning the workspace"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#9559: symbol search must inherit the enclosing request")]
fn search_symbols_inherits_outer_request() {
    let temp = tempfile::tempdir().unwrap();
    let analyzer = CountingAnalyzer::new(temp.path().to_path_buf(), &[]);
    let outer = AnalyzerQueryScope::new(&analyzer);
    super::navigation::search_symbols(&analyzer, widget_search_params(10));
    assert_eq!(
        *analyzer.observed_search_request.lock().unwrap(),
        Some(outer.outer_request().id())
    );
}

#[test]
fn rust_associated_type_directional_navigation() {
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetDefinitionParams, get_declarations_by_location,
        get_definitions_by_location,
    };
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    let source = "pub trait Runner {\n    type Output;\n}\npub struct Service;\nimpl Runner for Service {\n    type Output = i32;\n}\ntype Result = <Service as Runner>::Output;\n";
    let fixture = AnalyzerFixture::new_for_language(
        Language::Rust,
        &[
            ("src/lib.rs", source),
            (
                "src/other.rs",
                "use crate::Runner; impl<T> Runner for Box<T> { type Output = (); }",
            ),
        ],
    );
    let analyzer = fixture.analyzer.analyzer();
    let at = |line| GetDefinitionParams {
        references: vec![DefinitionReferenceQuery {
            path: "src/lib.rs".into(),
            line: Some(line),
            column: Some(10),
        }],
    };
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
    let (declarations, ledger) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
            analyzer,
            || get_declarations_by_location(analyzer, at(6)),
        );
    assert!(
        !ledger.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                kind: LookupKind::RustBoundTraitImplInventory
                    | LookupKind::RustUnresolvedTraitImplInventory,
                ..
            }
        )),
        "{:?}",
        ledger.keys()
    );
    assert!(
        declarations.results[0]
            .declarations
            .iter()
            .any(|target| target.start_line == 2),
        "{declarations:#?}"
    );
    let source_with_blanket = format!("{source}mod other;\n");
    let blanket_fixture = AnalyzerFixture::new_for_language(
        Language::Rust,
        &[
            ("src/lib.rs", &source_with_blanket),
            (
                "src/other.rs",
                "use crate::Runner; impl<T> Runner for Box<T> { type Output = (); }",
            ),
        ],
    );
    let blanket_declarations =
        get_declarations_by_location(blanket_fixture.analyzer.analyzer(), at(6));
    assert!(
        blanket_declarations.results[0]
            .declarations
            .iter()
            .any(|target| target.start_line == 2),
        "{blanket_declarations:#?}"
    );
    let definitions = get_definitions_by_location(
        analyzer,
        GetDefinitionParams {
            references: vec![DefinitionReferenceQuery {
                path: "src/lib.rs".into(),
                line: Some(8),
                column: Some(36),
            }],
        },
    );
    assert!(
        definitions.results[0]
            .definitions
            .iter()
            .any(|target| target.start_line == 6),
        "{definitions:#?}"
    );
}

#[test]
fn rust_incomplete_hierarchy_go_to_implementation_notes() {
    use crate::searchtools::lsp::{LspOperation, LspRequest, lsp};
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_core::cancellation::CancellationToken;
    let fixture = AnalyzerFixture::new_for_language(
        Language::Rust,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"partial\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/lib.rs",
                "mod missing;\npub trait Runnable {}\npub struct Worker;\nimpl Runnable for Worker {}\n",
            ),
        ],
    );
    let request = LspRequest {
        operation: LspOperation::GoToImplementation,
        file_path: "src/lib.rs".into(),
        line: 2,
        character: 11,
        query: None,
    };
    let result = lsp(
        fixture.analyzer.analyzer(),
        &request,
        &CancellationToken::new(),
    )
    .unwrap();
    assert!(
        result
            .notes
            .iter()
            .any(|note| note.contains("Note: incomplete (")
                && note.contains("there may be other implementations")),
        "{result:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a3155833f91e: oversized navigation published resolution before its batch guard"
)]
fn definition_and_type_batch_limits_leave_cold_resolution_empty() {
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetDefinitionParams, GetTypeParams, TypeReferenceQuery,
        get_definitions_by_location, get_type_by_location,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, WorkspaceAnalyzer};
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("A.java", "class A {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let count = || {
        store.conn.execute(|conn| {
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors",
                [],
                |row| row.get::<_, usize>(0),
            )
            .unwrap()
        })
    };
    assert_eq!(count(), 0);
    let definition = get_definitions_by_location(
        workspace.analyzer(),
        GetDefinitionParams {
            references: vec![
                DefinitionReferenceQuery {
                    path: "A.java".into(),
                    line: Some(1),
                    column: Some(1)
                };
                crate::searchtools::DEFINITION_LOOKUP_MAX_REFERENCES + 1
            ],
        },
    );
    assert_eq!(definition.results.len(), 1);
    assert_eq!(
        definition.results[0].diagnostics[0].kind,
        "too_many_references"
    );
    let types = get_type_by_location(
        workspace.analyzer(),
        GetTypeParams {
            references: vec![
                TypeReferenceQuery {
                    path: "A.java".into(),
                    line: Some(1),
                    column: Some(1)
                };
                crate::searchtools::TYPE_LOOKUP_MAX_REFERENCES + 1
            ],
        },
    );
    assert_eq!(types.results.len(), 1);
    assert_eq!(types.results[0].diagnostics[0].kind, "too_many_references");
    assert_eq!(count(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a3155833f91e: cancelled and timed-out preparation lost definition completion reasons"
)]
fn definition_preparation_preserves_cancellation_and_timeout() {
    use crate::searchtools::definitions::{
        DefinitionContextReferenceQuery, GetDefinitionByReferenceParams,
        get_definitions_by_reference_with_cancellation,
    };
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetDefinitionParams,
        get_definitions_by_location_with_cancellation,
    };
    use crate::searchtools::selectors::DefinitionLookupIncompleteReason as Reason;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, WorkspaceAnalyzer};
    use brokk_bifrost_core::cancellation::CancellationToken;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("A.java", "class A {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    assert_eq!(
        store.conn.execute(|conn| conn
            .query_row(
                "SELECT count(*) FROM resolution_fragment_interiors",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap()),
        0
    );
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .unwrap();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let timeout = CancellationToken::new().with_timeout(std::time::Duration::ZERO);
    assert!(timeout.is_cancelled());
    assert!(timeout.is_timed_out());
    for (token, reason, kind) in [
        (&cancelled, Reason::Cancelled, "cancelled"),
        (
            &timeout,
            Reason::TimeBudget,
            "definition_time_budget_exceeded",
        ),
    ] {
        let location = get_definitions_by_location_with_cancellation(
            pinned.analyzer().analyzer(),
            GetDefinitionParams {
                references: vec![DefinitionReferenceQuery {
                    path: "A.java".into(),
                    line: Some(1),
                    column: Some(7),
                }],
            },
            Some(token),
        );
        assert_eq!(location.results[0].status, "cancelled");
        assert_eq!(
            location.results[0].completion.incomplete_reason(),
            Some(reason)
        );
        assert_eq!(location.results[0].diagnostics[0].kind, kind);
        let reference = get_definitions_by_reference_with_cancellation(
            pinned.analyzer().analyzer(),
            GetDefinitionByReferenceParams {
                references: vec![DefinitionContextReferenceQuery {
                    symbol: "A".into(),
                    context: "A".into(),
                    target: "A".into(),
                }],
            },
            Some(token),
        );
        assert_eq!(reference.results[0].status, "cancelled");
        assert_eq!(
            reference.results[0].completion.incomplete_reason(),
            Some(reason)
        );
        assert_eq!(reference.results[0].diagnostics[0].kind, kind);
    }
}

fn receiver_results(
    source: &str,
    owner: &str,
) -> (
    crate::searchtools::navigation::TypeLookupResult,
    crate::searchtools::navigation::DefinitionLookupResult,
) {
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetTypeParams, TypeReferenceQuery, get_type_by_location,
        render_definition_lookup,
    };
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupStatus, NavigationLookupOutcome,
    };
    use brokk_bifrost_analysis::navigation::NavigationOperation;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
            ),
            ("src/lib.rs", source),
        ],
    );
    let analyzer = fixture.analyzer.analyzer();
    let pack_id = "fixture.receiver-owner";
    let pack = serde_json::json!({
        "schema_version": 2, "pack_id": pack_id, "version": "1.0.0",
        "producer": {"name": "fixture", "version": "1.0.0"},
        "language": "rust", "ecosystem": "cargo",
        "compatibility": {"bifrost": "*", "toolchains": []},
        "provenance": {"source": "fixture"}, "license": "NOASSERTION",
        "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{"id": "declarations.fixture", "activation": [{}], "payload": {
            "kind": "declaration_facts",
            "types": [{"id": "type.record", "name": owner, "type_kind": "struct", "visibility": "public",
                "locator": {"kind": "artifact", "path": "api.rs", "symbol": owner}}],
            "members": [{"id": "member.modeled", "owner": "type.record", "name": "modeled", "member_kind": "method", "visibility": "public",
                "signature": {"parameters": []},
                "locator": {"kind": "artifact", "path": "api.rs", "symbol": format!("{owner}.modeled")}}],
            "relations": []
        }}]
    });
    brokk_bifrost_analysis::test_support::activate_rust_declaration_pack(analyzer, pack_id, &pack);
    let receiver = source.find("x.modeled").unwrap();
    let line_start = source[..receiver].rfind('\n').unwrap() + 1;
    let type_result = get_type_by_location(
        analyzer,
        GetTypeParams {
            references: vec![TypeReferenceQuery {
                path: "src/lib.rs".to_owned(),
                line: Some(2),
                column: Some(receiver - line_start + 1),
            }],
        },
    );
    let result = type_result.results.into_iter().next().unwrap();
    let focus = receiver + 2;
    let outcome = NavigationLookupOutcome {
        modeled_definitions: Vec::new(),
        evidence: Default::default(),
        status: DefinitionLookupStatus::NoDefinition,
        reference: Some(ResolvedReferenceSite {
            path: "src/lib.rs".to_owned(),
            text: "modeled".to_owned(),
            range: Range {
                start_byte: focus,
                end_byte: focus + 7,
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: focus,
            focus_end_byte: focus + 7,
        }),
        targets: Vec::new(),
        lexical_definition: None,
        diagnostics: Vec::new(),
        structure_unavailable: false,
        unproven_link_unit: false,
        truncated: false,
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut cache = DefinitionCandidateRenderCache::default();
    let rendered = render_definition_lookup(
        analyzer,
        scope.token(),
        DefinitionReferenceQuery {
            path: "src/lib.rs".to_owned(),
            line: Some(2),
            column: Some(focus - line_start + 1),
        },
        &ProjectFile::new(fixture.project_root(), "src/lib.rs"),
        outcome,
        NavigationOperation::Definition,
        &mut cache,
    );
    (result, rendered)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22235: the observed pass skipped the public request refusals"
)]
fn observed_pass_refuses_the_requests_the_public_pass_refuses() {
    use crate::searchtools::{
        DefinitionReferenceQuery, GetDefinitionParams, get_definitions_by_location,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, WorkspaceAnalyzer};
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("A.java", "class A {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let analyzer = workspace.analyzer();
    let params = || GetDefinitionParams {
        references: vec![
            DefinitionReferenceQuery {
                path: "A.java".into(),
                line: Some(1),
                column: Some(1),
            };
            crate::searchtools::DEFINITION_LOOKUP_MAX_REFERENCES + 1
        ],
    };
    let public = get_definitions_by_location(analyzer, params()).results;
    let observed = crate::searchtools::observe_definition_pass(analyzer, params());
    assert_eq!(public.len(), 1);
    assert_eq!(observed.len(), 1);
    assert_eq!(public[0].diagnostics[0].kind, "too_many_references");
    assert_eq!(
        serde_json::to_value(&observed[0].result).unwrap(),
        serde_json::to_value(&public[0]).unwrap()
    );
    assert_eq!(observed[0].focus, None);
}

#[test]
fn resolved_receiver_type_selects_modeled_member() {
    let source = "pub struct Record;\npub fn run(mut x: &mut Record) { x.modeled(); }\n";
    let (ty, rendered) = receiver_results(source, "fixture.Record");
    assert_eq!(ty.status, "resolved", "{ty:#?}");
    assert_eq!(ty.types.len(), 1, "{ty:#?}");
    assert_eq!(rendered.status, "resolved", "{rendered:#?}");
    assert!(rendered.completion.is_complete(), "{rendered:#?}");
    assert_eq!(rendered.definitions.len(), 1, "{rendered:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22216: incomplete receiver type must not prove a modeled member"
)]
fn incomplete_receiver_type_does_not_prove_modeled_member() {
    let source = "pub struct Record;\nfn run(r: &Record, flag: bool) { let x = if flag { r } else { panic!() }; x.modeled(); }\n";
    let (ty, rendered) = receiver_results(source, "fixture.Record");
    assert_eq!(ty.status, "incomplete", "{ty:#?}");
    assert_eq!(ty.types.len(), 1, "{ty:#?}");
    assert_eq!(rendered.status, "incomplete", "{rendered:#?}");
    assert!(rendered.definitions.is_empty(), "{rendered:#?}");
    assert!(!rendered.completion.is_complete(), "{rendered:#?}");
    assert!(
        rendered
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "receiver_owner_unknown"),
        "{rendered:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22216: a doubtful receiver selected a same-name member of an unrelated type"
)]
fn doubtful_receiver_does_not_select_unrelated_modeled_member() {
    let source = "pub struct Record;\nfn run(r: &Record, flag: bool) { let x = if flag { r } else { panic!() }; x.modeled(); }\n";
    let (ty, rendered) = receiver_results(source, "fixture.Other");
    assert_eq!(ty.status, "incomplete", "{ty:#?}");
    assert_eq!(ty.types.len(), 1, "{ty:#?}");
    assert_eq!(rendered.status, "incomplete", "{rendered:#?}");
    assert!(rendered.definitions.is_empty(), "{rendered:#?}");
    assert!(!rendered.completion.is_complete(), "{rendered:#?}");
    assert!(
        rendered
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "receiver_owner_unknown"),
        "{rendered:#?}"
    );
}

#[test]
fn receiver_owner_veto_judges_owner_members_by_call_arity() {
    use crate::searchtools::navigation::{
        DefinitionReferenceQuery, GetDefinitionParams, get_definitions_by_location,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence;

    let source = "package fixture;\n@com.acme.GenerateBuilder class Derived {} class Use { void run(Derived x) { x.f(); x.f(1); } }\n";
    let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
        Language::Java,
        &[("src/fixture/Derived.java", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let mut pack: serde_json::Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../bifrost-analysis/testdata/semantic-model-packs/generator-rules-v1.json"
    )))
    .unwrap();
    pack["pack_id"] = serde_json::json!("fixture.receiver-generator");
    pack["completeness"] = serde_json::json!("complete");
    pack["safety"] = serde_json::json!({"generated_code_only": false, "review_required": false});
    pack["shards"][0]["activation"] = serde_json::json!([{}]);
    pack["shards"][0]["payload"]["rules"][0]["emissions"] = serde_json::json!([{
        "kind":"declaration", "id":{"op":"literal", "value":"fixture.derived.one"},
        "name":{"op":"literal", "value":"f"},
        "declaration":{"kind":"member", "owner":{"op":"literal", "value":"type.derived"},
            "member_kind":"method", "visibility":"public", "signature":{"parameters":[
                {"name":{"op":"literal","value":"arg"},"type":{"kind":"named","name":{"op":"literal","value":"int"}}}
            ]}}
    }]);
    pack["shards"].as_array_mut().unwrap().push(serde_json::json!({
        "id":"declarations.fixture", "activation":[{}], "payload":{
            "kind":"declaration_facts", "types":[
                {"id":"type.object", "name":"java.lang.Object", "type_kind":"class", "visibility":"public", "locator":{"kind":"artifact", "path":"api", "symbol":"java.lang.Object"}},
                {"id":"type.derived", "name":"fixture.Derived", "type_kind":"class", "visibility":"public", "locator":{"kind":"artifact", "path":"api", "symbol":"fixture.Derived"}}
            ], "members":[], "relations":[]
        }
    }));
    let catalog = brokk_bifrost_analysis::test_support::embedded_session_semantic_pack_fixture(
        "fixture.receiver-generator",
        serde_json::to_vec(&pack).unwrap(),
    );
    let activation = brokk_bifrost_analysis::test_support::activate_semantic_model_fixture(
        analyzer,
        &catalog,
        "fixture.receiver-generator",
        SemanticModelActivationEvidence {
            language: "java".into(),
            ecosystem: "maven".into(),
            authored_block: None,
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        },
    );
    assert!(
        matches!(
            activation,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. }
        ),
        "{activation:?}"
    );
    let _scope =
        brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_outer_request(
            analyzer,
            brokk_bifrost_analysis::analyzer::OuterRequest::new(),
        );
    let line_start = source.find('\n').unwrap() + 1;
    let references = ["x.f()", "x.f(1)"].map(|call| DefinitionReferenceQuery {
        path: "src/fixture/Derived.java".into(),
        line: Some(2),
        column: Some(source.find(call).unwrap() + 2 - line_start + 1),
    });
    let results = get_definitions_by_location(
        analyzer,
        GetDefinitionParams {
            references: references.into(),
        },
    )
    .results;
    let [negative, selected] = results.as_slice() else {
        panic!("{results:#?}")
    };
    assert_eq!(negative.status, "no_definition", "{negative:#?}");
    assert!(negative.completion.is_complete(), "{negative:#?}");
    assert!(negative.definitions.is_empty(), "{negative:#?}");
    assert!(
        !negative
            .diagnostics
            .iter()
            .any(|d| d.kind == "receiver_owner_member_unselected"),
        "{negative:#?}"
    );
    // The applicable call controls that the same owner reaches the veto.
    assert_eq!(selected.status, "incomplete", "{selected:#?}");
    assert!(selected.definitions.is_empty(), "{selected:#?}");
    assert!(
        selected.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "receiver_owner_member_unselected"
                && diagnostic.message.contains("type.derived")
                && diagnostic.message.contains("fixture.derived.one")
        }),
        "{selected:#?}"
    );
}

#[test]
fn definition_target_status_partition_is_exhaustive() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus as Status;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    // Match the source enum without a wildcard so a new status requires review.
    fn expected(status: Status) -> bool {
        match status {
            Status::Resolved | Status::NoDefinition | Status::NotAReference => true,
            Status::Unavailable
            | Status::Incomplete
            | Status::Cancelled
            | Status::UnresolvableImportBoundary
            | Status::Ambiguous
            | Status::UnsupportedLanguage
            | Status::InvalidLocation
            | Status::NotFound
            | Status::ExceededBudget(_) => false,
        }
    }
    for status in [
        Status::Resolved,
        Status::NoDefinition,
        Status::NotAReference,
        Status::Unavailable,
        Status::Incomplete,
        Status::Cancelled,
        Status::UnresolvableImportBoundary,
        Status::Ambiguous,
        Status::UnsupportedLanguage,
        Status::InvalidLocation,
        Status::NotFound,
        Status::ExceededBudget(ReceiverBudgetLimit::TotalWork),
    ] {
        assert_eq!(
            super::definitions::definition_status_proves_targets(status.as_str()),
            expected(status),
            "{status:?}"
        );
    }
    assert!(super::definitions::definition_status_proves_targets(
        "no_declaration"
    ));
}
