//! The analyzer-bound fixtures for [`brokk_bifrost_cpp::diagnostics`].
//!
//! The pass itself moved with the language knowledge; what it needs from this
//! side is a `CppAnalyzer` built over a real compile database, which the C++
//! crate cannot construct because it names no analyzer type.
//!
//! These assert on the report's outcomes, not just on its diagnostics: since
//! #1627 an empty diagnostic list means "nothing unknown here" only when the
//! report is also `Complete`.

use crate::analyzer::CppAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticIncompleteReason;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticReportStatus;

use brokk_bifrost_core::analyzer::project::TestProject;
use brokk_bifrost_cpp::diagnostics::collect_cpp_semantic_diagnostics;

fn analyzer_fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, CppAnalyzer, ProjectFile) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for (path, source) in files {
        ProjectFile::new(root.clone(), path)
            .write(source)
            .expect("fixture file");
    }
    let project = TestProject::new(root.clone(), Language::Cpp);
    let analyzer = CppAnalyzer::from_project(project);
    let file = ProjectFile::new(root, "src/main.cpp");
    (temp, analyzer, file)
}

fn has_incomplete_reason(
    report: &SemanticDiagnosticReport,
    matcher: fn(&SemanticDiagnosticIncompleteReason) -> bool,
) -> bool {
    report.incomplete_reasons().any(matcher)
}

#[test]
fn a_file_the_compile_database_does_not_name_is_unjudged_not_clean() {
    let (_temp, analyzer, file) = analyzer_fixture(&[("src/main.cpp", "MissingType value;")]);
    let report = collect_cpp_semantic_diagnostics(&analyzer, &file, "MissingType value;");

    assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
    assert_eq!(
        SemanticDiagnosticReportStatus::Incomplete,
        report.status(),
        "{:#?}",
        report.outcomes()
    );
    assert!(
        has_incomplete_reason(&report, |reason| {
            matches!(
            reason,
            SemanticDiagnosticIncompleteReason::MissingDependencyDiscovery {
                boundary: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalUnknown
            }
        )
        }),
        "{:#?}",
        report.outcomes()
    );
}
#[test]
fn a_command_line_macro_name_is_unjudged_rather_than_resolved() {
    let (_temp, analyzer, file) = analyzer_fixture(&[
        (
            "src/main.cpp",
            "FEATURE value;\ntemplate <typename T> T value_for();",
        ),
        (
            "compile_commands.json",
            r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-D","FEATURE","-c","src/main.cpp"]}]"#,
        ),
    ]);
    let source = "FEATURE value;\ntemplate <typename T> T value_for();";
    let report = collect_cpp_semantic_diagnostics(&analyzer, &file, source);

    assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
    assert!(
        has_incomplete_reason(&report, |reason| matches!(
            reason,
            SemanticDiagnosticIncompleteReason::UnsupportedGeneratedSurface { .. }
        )),
        "{:#?}",
        report.outcomes()
    );
}

#[test]
fn compile_configurations_agree_on_forward_and_defined_type_evidence() {
    // A forward declaration and a body both introduce Type, but only the body
    // proves a definition site. Different compile contexts must retain that
    // disagreement rather than report an unconditionally resolved type.
    let source = "#include \"types.hpp\"\nType* value;\n";
    for (left, right, status) in [
        (
            "struct Type;",
            "struct Type {};",
            SemanticDiagnosticReportStatus::Incomplete,
        ),
        (
            "struct Type;",
            "struct Type;",
            SemanticDiagnosticReportStatus::Complete,
        ),
        (
            "struct Type {};",
            "struct Type {};",
            SemanticDiagnosticReportStatus::Complete,
        ),
    ] {
        let database = r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-I","left","-c","src/main.cpp"]},{"directory":".","file":"src/main.cpp","arguments":["clang++","-I","right","-c","src/main.cpp"]}]"#;
        let (_temp, analyzer, file) = analyzer_fixture(&[
            ("src/main.cpp", source),
            ("compile_commands.json", database),
            ("left/types.hpp", left),
            ("right/types.hpp", right),
        ]);
        let report = collect_cpp_semantic_diagnostics(&analyzer, &file, source);
        assert_eq!(
            report.status(),
            status,
            "{left} / {right}: {:#?}",
            report.outcomes()
        );
        assert!(!report.outcomes().is_empty(), "Type was actually judged");
        assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
        assert_eq!(
            has_incomplete_reason(&report, |reason| matches!(reason,
            SemanticDiagnosticIncompleteReason::UnsupportedSemantics { detail }
                if detail.contains("disagree about type `Type`"))),
            status == SemanticDiagnosticReportStatus::Incomplete
        );
    }
}

const INCLUDE_SOURCE: &str = "#include \"types.hpp\"\nType* value;\n";
const INCLUDE_DATABASE: &str = r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-I","inc","-c","src/main.cpp"]}]"#;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14869: the include closure read headers from the live disk instead of the selected view"
)]
fn include_closure_parses_the_selected_views_header_bytes() {
    use brokk_bifrost_core::analyzer::project::Project;
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for (path, source) in [
        ("src/main.cpp", INCLUDE_SOURCE),
        ("compile_commands.json", INCLUDE_DATABASE),
        // The first header does not declare `Type`; the second does.
        ("src/types.hpp", "struct Other {};\n"),
    ] {
        ProjectFile::new(root.clone(), path)
            .write(source)
            .expect("fixture file");
    }
    let analyzer = CppAnalyzer::new(
        Arc::new(TestProject::new(root.clone(), Language::Cpp)) as Arc<dyn Project>
    );
    let file = ProjectFile::new(root.clone(), "src/main.cpp");

    let disk = collect_cpp_semantic_diagnostics(&analyzer, &file, INCLUDE_SOURCE);
    assert_eq!(1, disk.diagnostics().len(), "{:#?}", disk.outcomes());

    ProjectFile::new(root.clone(), "src/types.hpp")
        .write("struct Type {};\n")
        .expect("edited header");
    let analyzer = CppAnalyzer::new(
        Arc::new(TestProject::new(root.clone(), Language::Cpp)) as Arc<dyn Project>
    );
    let selected = collect_cpp_semantic_diagnostics(&analyzer, &file, INCLUDE_SOURCE);
    assert!(
        selected.diagnostics().is_empty(),
        "{:#?}",
        selected.outcomes()
    );
    assert_eq!(
        SemanticDiagnosticReportStatus::Complete,
        selected.status(),
        "{:#?}",
        selected.outcomes()
    );
}

#[test]
fn an_include_with_no_candidate_header_stays_external_declared_unindexed() {
    let (_temp, analyzer, file) = analyzer_fixture(&[
        ("src/main.cpp", INCLUDE_SOURCE),
        ("compile_commands.json", INCLUDE_DATABASE),
    ]);
    let report = collect_cpp_semantic_diagnostics(&analyzer, &file, INCLUDE_SOURCE);

    assert!(
        has_incomplete_reason(&report, |reason| {
            matches!(
            reason,
            SemanticDiagnosticIncompleteReason::MissingDependencyDiscovery {
                boundary: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed
            }
        )
        }),
        "{:#?}",
        report.outcomes()
    );
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14869: a refused competing include candidate was dropped as not-a-file and the other header proved the closure"
)]
fn a_refused_competing_header_candidate_stops_the_closure_proof() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("inc")).expect("include root");
    let root = root.canonicalize().expect("canonical root");
    let outside = temp.path().canonicalize().expect("outside").join("outside");
    std::fs::create_dir_all(&outside).expect("outside dir");
    std::fs::write(outside.join("types.hpp"), "struct Type {};\n").expect("outside header");
    for (path, source) in [
        ("src/main.cpp", INCLUDE_SOURCE),
        ("compile_commands.json", INCLUDE_DATABASE),
        ("src/types.hpp", "struct Type {};\n"),
    ] {
        ProjectFile::new(root.clone(), path)
            .write(source)
            .expect("fixture file");
    }
    // The competing candidate is a symlink leaving the workspace. The project
    // refuses it, so it cannot count as absent and leave `src/types.hpp` alone.
    std::os::unix::fs::symlink(outside.join("types.hpp"), root.join("inc/types.hpp"))
        .expect("refused candidate");
    let analyzer = CppAnalyzer::from_project(TestProject::new(root.clone(), Language::Cpp));
    let file = ProjectFile::new(root, "src/main.cpp");

    let report = collect_cpp_semantic_diagnostics(&analyzer, &file, INCLUDE_SOURCE);

    assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
    assert_eq!(
        SemanticDiagnosticReportStatus::Incomplete,
        report.status(),
        "{:#?}",
        report.outcomes()
    );
    assert!(
        has_incomplete_reason(&report, |reason| matches!(
            reason,
            SemanticDiagnosticIncompleteReason::CanonicalFactsUnavailable { detail }
                if detail.contains("inc/types.hpp") && detail.contains("Refused")
        )),
        "{:#?}",
        report.outcomes()
    );
}
