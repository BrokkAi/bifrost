use crate::analyzer::rust::test_support::certified_analyzer;
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use std::path::Path;

const MANIFEST: &str =
    "[package]\nname = \"cognitive_cross_file\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

const TYPES: &str = r#"pub struct Widget;

impl Widget {
    pub fn make() -> u32 {
        if true { 1 } else { 0 }
    }
}
"#;

const IMPL: &str = r#"impl crate::types::Widget {
    pub fn run(&self) -> u32 {
        let mut total = 0;
        for value in 0..3 {
            if value > 1 { total += 1; }
        }
        total
    }
}
"#;

const CANONICAL_LIB: &str = "mod types;\nmod imp;\n";

const PATH_MOUNTED_LIB: &str =
    "#[path = \"model/widget.rs\"]\nmod types;\n#[path = \"logic/widget_impl.rs\"]\nmod imp;\n";

#[track_caller]
fn fixture(files: &[(&str, &str)]) -> (AnalyzerFixture, crate::analyzer::rust::RustAnalyzer) {
    let fixture = AnalyzerFixture::new_for_language(Language::Rust, files);
    let (_workspace, analyzer) = certified_analyzer(&fixture.project_root());
    (fixture, analyzer)
}

#[track_caller]
fn cognitive(analyzer: &crate::analyzer::rust::RustAnalyzer, path: &str) -> Vec<(String, u32)> {
    let file: ProjectFile = analyzer
        .project()
        .file_by_rel_path(Path::new(path))
        .unwrap_or_else(|| panic!("{path} is part of the fixture"));
    analyzer
        .compute_cognitive_complexities(&file)
        .into_iter()
        .map(|(unit, complexity)| (unit.fq_name(), complexity))
        .collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20573: a Rust cross-file impl method is a declaration but not a rendering-hierarchy child, so cognitive complexity dropped it"
)]
fn canonical_cross_file_impl_methods_come_from_the_declaration_inventory() {
    let (_fixture, analyzer) = fixture(&[
        ("Cargo.toml", MANIFEST),
        ("src/lib.rs", CANONICAL_LIB),
        ("src/types.rs", TYPES),
        ("src/imp.rs", IMPL),
    ]);

    assert_eq!(
        cognitive(&analyzer, "src/types.rs"),
        vec![("cognitive_cross_file.types.Widget.make".to_string(), 1)],
        "the types file owns only the inherent method"
    );
    assert_eq!(
        cognitive(&analyzer, "src/imp.rs"),
        vec![("cognitive_cross_file.types.Widget.run".to_string(), 3)],
        "the impl file owns the cross-file method and no foreign unit"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20573: #[path] mounts kept a cross-file impl method out of the rendering hierarchy and cognitive complexity"
)]
fn noncanonical_path_mounts_keep_cross_file_impl_methods_in_the_declaration_inventory() {
    let (_fixture, analyzer) = fixture(&[
        ("Cargo.toml", MANIFEST),
        ("src/lib.rs", PATH_MOUNTED_LIB),
        ("src/model/widget.rs", TYPES),
        ("src/logic/widget_impl.rs", IMPL),
    ]);

    assert_eq!(
        cognitive(&analyzer, "src/model/widget.rs"),
        vec![(
            "cognitive_cross_file.model.widget.Widget.make".to_string(),
            1
        )],
        "a #[path] mount keeps the mounted source file in the declaration inventory"
    );
    assert_eq!(
        cognitive(&analyzer, "src/logic/widget_impl.rs"),
        vec![("cognitive_cross_file.types.Widget.run".to_string(), 3)],
        "a #[path] mount keeps the cross-file method and no foreign unit"
    );
}
