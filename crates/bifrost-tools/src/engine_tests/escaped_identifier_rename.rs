#[test]
#[brokk_bifrost_test_macros::hardwon("#19002: rename rejected JavaScript dollar identifiers")]
fn production_rename_javascript_dollar_identifier() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, rename::RenameSelection};
    use brokk_bifrost_core::analyzer::model::Language;
    // A plain script declaration is a deliberate fail-closed global-usage gap
    // after #19002; keep this fixture module-local so the rename can certify its
    // reference enumeration while still testing dollar-identifier validation.
    let source = "function old() {}\nold();\nexport {};\n";
    let fixture = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let rename = |name| {
        crate::symbol_rename::rename_symbol(
            workspace.analyzer(),
            fixture.project(),
            fixture.file("main.js"),
            RenameSelection::ByteOffset(source.find("old").unwrap()),
            name,
        )
    };
    let result = rename("$new").unwrap();
    let mut actual = source.to_owned();
    for edit in result.files[0].edits.iter().rev() {
        actual.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
    }
    assert_eq!(actual, "function $new() {}\n$new();\nexport {};\n");
    assert_eq!(rename("#new").unwrap_err().kind, "invalid_name");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18720: C# escaped declarations and uses must be renamed together"
)]
fn production_rename_18720_csharp_escaped_identifiers() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, rename::RenameSelection};
    use brokk_bifrost_core::analyzer::model::Language;
    for (source, expected, old) in [
        (
            "class Main { void @foo() {} void Call() { foo(); @foo(); } }\n",
            "class Main { void renamed() {} void Call() { renamed(); renamed(); } }\n",
            "foo",
        ),
        (
            "class Main { void @class() {} void Call() { @class(); } }\n",
            "class Main { void renamed() {} void Call() { renamed(); } }\n",
            "class",
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Main.cs", source)
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let first = source.find(&format!("@{old}")).unwrap();
        let bare_use = source.find(&format!("{old}();"));
        for offset in [Some(first), Some(source.rfind(old).unwrap()), bare_use]
            .into_iter()
            .flatten()
        {
            let result = crate::symbol_rename::rename_symbol(
                workspace.analyzer(),
                fixture.project(),
                fixture.file("Main.cs"),
                RenameSelection::ByteOffset(offset),
                "renamed",
            )
            .unwrap();
            let mut actual = source.to_owned();
            for edit in result.files[0].edits.iter().rev() {
                actual.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
            }
            assert_eq!(actual, expected);
        }
        let error = crate::symbol_rename::rename_symbol(
            workspace.analyzer(),
            fixture.project(),
            fixture.file("Main.cs"),
            RenameSelection::ByteOffset(first),
            "class",
        )
        .unwrap_err();
        assert_eq!(error.kind, "invalid_name");
    }
    let source = "class Main { void @class() {} void Call() { var s = @\"class\"; } }";
    let fixture = InlineTestProject::with_language(Language::CSharp)
        .file("Main.cs", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    assert!(
        crate::symbol_rename::rename_symbol(
            workspace.analyzer(),
            fixture.project(),
            fixture.file("Main.cs"),
            RenameSelection::ByteOffset(source.rfind("class").unwrap()),
            "renamed"
        )
        .is_err()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18720: Kotlin backtick spellings could produce incomplete or incorrect rename edits"
)]
fn production_rename_18720_kotlin_backtick_refusal() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, rename::RenameSelection};
    use brokk_bifrost_core::analyzer::model::Language;
    for (source, name) in [
        ("fun `foo`() {}\nfun caller() { foo(); `foo`() }\n", "foo"),
        ("fun `when`() {}\nfun caller() { `when`() }\n", "when"),
        ("fun `my test`() {}\n", "my test"),
        ("class `My Type`\n", "My Type"),
    ] {
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("Main.kt", source)
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert!(
            workspace
                .analyzer()
                .declarations(&fixture.file("Main.kt"))
                .iter()
                .any(|unit| unit.identifier() == name)
        );
        let first = source.find(name).unwrap();
        let backtick = first - 1;
        let quoted_use = source.rfind(&format!("`{name}`")).unwrap();
        let bare_use = source.find(&format!(" {name}()")).map(|i| i + 1);
        for offset in [Some(first), Some(backtick), Some(quoted_use), bare_use]
            .into_iter()
            .flatten()
        {
            let error = crate::symbol_rename::rename_symbol(
                workspace.analyzer(),
                fixture.project(),
                fixture.file("Main.kt"),
                RenameSelection::ByteOffset(offset),
                "renamed",
            )
            .unwrap_err();
            assert_eq!(
                error.kind, "unsupported",
                "{source:?} at {offset}: {error:?}"
            );
            assert!(error.message.contains("#18829"));
        }
    }
    // The selected spelling alone must refuse even when the declaration is bare.
    let source = "fun foo() {}\nfun caller() { `foo`() }\n";
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file("Main.kt", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    assert!(
        workspace
            .analyzer()
            .declarations(&fixture.file("Main.kt"))
            .iter()
            .any(|unit| unit.identifier() == "foo")
    );
    let error = crate::symbol_rename::rename_symbol(
        workspace.analyzer(),
        fixture.project(),
        fixture.file("Main.kt"),
        RenameSelection::ByteOffset(source.find("`foo`").unwrap()),
        "renamed",
    )
    .unwrap_err();
    assert_eq!(error.kind, "unsupported");
    assert!(error.message.contains("#18829"));
    let source = "fun foo() {}\nfun caller() { foo() }\n";
    let fixture = InlineTestProject::with_language(Language::Kotlin)
        .file("Main.kt", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let error = crate::symbol_rename::rename_symbol(
        workspace.analyzer(),
        fixture.project(),
        fixture.file("Main.kt"),
        RenameSelection::ByteOffset(source.find("foo").unwrap()),
        "when",
    )
    .unwrap_err();
    assert_eq!(error.kind, "invalid_name");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18720: Scala backticks could produce incomplete rename results"
)]
fn production_rename_18720_scala_refusal() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, rename::RenameSelection};
    use brokk_bifrost_core::analyzer::model::Language;
    let type_source = "class `My Type`\n";
    let type_fixture = InlineTestProject::with_language(Language::Scala)
        .file("Main.scala", type_source)
        .build();
    let type_workspace = type_fixture.workspace_analyzer(AnalyzerConfig::default());
    for offset in [
        type_source.find('`').unwrap(),
        type_source.find("Type").unwrap(),
        type_source.rfind('`').unwrap(),
    ] {
        let error = crate::symbol_rename::rename_symbol(
            type_workspace.analyzer(),
            type_fixture.project(),
            type_fixture.file("Main.scala"),
            RenameSelection::ByteOffset(offset),
            "Renamed",
        )
        .unwrap_err();
        assert_eq!(error.kind, "unsupported");
    }
    let source = "object Main { def `type`(): Unit = {}; def caller(): Unit = { `type`() } }\n";
    let fixture = InlineTestProject::with_language(Language::Scala)
        .file("Main.scala", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    assert!(
        workspace
            .analyzer()
            .declarations(&fixture.file("Main.scala"))
            .iter()
            .any(|unit| unit.identifier() == "`type`")
    );
    for offset in [source.find("type").unwrap(), source.rfind("type").unwrap()] {
        let error = crate::symbol_rename::rename_symbol(
            workspace.analyzer(),
            fixture.project(),
            fixture.file("Main.scala"),
            RenameSelection::ByteOffset(offset),
            "renamed",
        )
        .unwrap_err();
        assert_eq!(error.kind, "unsupported");
        assert!(error.message.contains("#18786"));
    }
}

#[test]
fn scala_value_apply_rename_updates_spelled_references() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, rename::RenameSelection};
    use brokk_bifrost_core::analyzer::model::Language;

    let source = "class Foo { def apply(i: Int): Int = i; def unary_- : Foo = this }\nobject Main { val apply = new Foo; val x = apply(0); val y = -apply }\n";
    let fixture = InlineTestProject::with_language(Language::Scala)
        .file("Main.scala", source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let rename = |offset, replacement| {
        crate::symbol_rename::rename_symbol(
            workspace.analyzer(),
            fixture.project(),
            fixture.file("Main.scala"),
            RenameSelection::ByteOffset(offset),
            replacement,
        )
    };
    let error = rename(source.find("val apply").unwrap() + 4, "renamed").unwrap_err();
    assert_eq!(error.kind, "incomplete_analysis");
    assert!(error.message.contains("scala-apply"), "{error:?}");

    let source = source
        .replace("val apply =", "val applier =")
        .replace("= apply(0)", "= applier(0)")
        .replace("= -apply", "= -applier");
    let fixture = InlineTestProject::with_language(Language::Scala)
        .file("Main.scala", &source)
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let result = crate::symbol_rename::rename_symbol(
        workspace.analyzer(),
        fixture.project(),
        fixture.file("Main.scala"),
        RenameSelection::ByteOffset(source.find("val applier").unwrap() + 4),
        "renamed",
    )
    .unwrap();
    let mut actual = source.to_owned();
    for edit in result.files[0].edits.iter().rev() {
        actual.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
    }
    assert_eq!(
        actual,
        source
            .replace("val applier =", "val renamed =")
            .replace("= applier(0)", "= renamed(0)")
            .replace("= -applier", "= -renamed")
    );
}
