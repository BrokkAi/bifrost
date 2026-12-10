#[cfg(test)]
mod python_extraction_tests {

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_analysis::analyzer::structural::index::SnapshotStructuralIndexCache;

    use brokk_bifrost_analysis::analyzer::structural::index::StructuralIndexAcquisition;

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#2445: master's import-binding cell gave a later capture its answer without the fill's reads"
    )]
    fn reference_edges_import_binding_memo_replays_reads_across_captures() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier;
        use brokk_bifrost_analysis::test_support::token_range;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_python_analysis::analyzer::PythonAnalyzer;

        // Match the Python shape of the aliased-import-kinds golden fixture.
        let source = "import a as b\nfrom a import x as y\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", "def x():\n    pass\n")
            .file("caller.py", source)
            .build();
        let analyzer = PythonAnalyzer::from_project(project.project().clone());
        let file = project.file("caller.py");
        let classifier =
            ReferenceSiteClassifier::new(&analyzer, &file).expect("Python must provide facts");
        let (start, end) = token_range(source, "from a import x as y", "y");

        let (first, first_reads) = capture_query_reads(&analyzer, || {
            classifier.is_import_binding_reference(&file, start, end)
        });
        let (second, second_reads) = capture_query_reads(&analyzer, || {
            classifier.is_import_binding_reference(&file, start, end)
        });

        assert!(first, "the alias must fill the import-binding memo");
        assert!(second, "the same classifier must retain its import answer");
        let first_keys = first_reads.keys();
        assert_eq!(second_reads.keys(), first_keys);
        assert!(
            first_keys
                .iter()
                .any(|key| matches!(key, ReadKey::File { .. })),
            "the fill must record the file it read: {first_keys:?}"
        );
        assert_eq!(first_reads.unattributed_reads(), 0);
        assert_eq!(second_reads.unattributed_reads(), 0);
    }

    /// #1459: an empty file (a real workspace shape -- empty `__init__.py`)
    /// must not abort the provider index. Before the fix,
    /// `extract_file_facts_limited` returned `Unavailable` for empty sources,
    /// this acquire came back `Unavailable { "structural index facts
    /// unavailable" }`, and the whole Python slice fell back to scan mode for
    /// the session.
    #[test]
    #[hardwon("#1459: an empty file prevented the structural provider index from completing")]
    fn empty_file_does_not_abort_the_provider_index() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        let empty = ProjectFile::new(root.clone(), "pkg/__init__.py");
        empty.write("").expect("write empty file");
        let module = ProjectFile::new(root.clone(), "pkg/module.py");
        module
            .write("def real_function():\n    return 1\n")
            .expect("write module");
        let analyzer = brokk_bifrost_python_analysis::analyzer::PythonAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Python,
            ),
        );
        let providers =
            brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer::structural_fact_providers(
                &analyzer,
            );
        let provider = *providers.first().expect("python structural provider");

        let cache = SnapshotStructuralIndexCache::new_with_budget(
            64 * 1024 * 1024,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        );
        let StructuralIndexAcquisition::Ready { index, .. } =
            cache.acquire(provider, &CancellationToken::default())
        else {
            panic!("empty file must not reject the index")
        };
        assert!(index.file(&empty).is_some());
        assert!(index.file(&module).is_some());
    }
    #[test]
    fn syntax_access_agrees_with_decided_python_field_facets() {
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier;
        use brokk_bifrost_analysis::analyzer::structural::syntax_access::{
            AccessDisposition, syntax_access_disposition,
        };
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, Language};
        use brokk_bifrost_core::analyzer::usages::model::ReferenceKind;
        use brokk_bifrost_python_analysis::analyzer::PythonAnalyzer;

        let source = "class C:\n    def f(self):\n        self.x = 1\n        value = self.x\n        self.x += 1\n        self.x = self.x + 1\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("fixture.py", source)
            .build();
        let file = project.file("fixture.py");
        let analyzer = PythonAnalyzer::from_project(project.project().clone());
        let classifier = ReferenceSiteClassifier::new(&analyzer, &file).expect("Python facts");
        let target = CodeUnit::new(file, CodeUnitType::Field, "C", "x");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut decided = 0;
        let mut writes = 0;
        for (start, _) in source.match_indices("self.x") {
            let end = start + "self.x".len();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, end)
                .unwrap();
            let syntax = syntax_access_disposition(Language::Python, node, source);
            let facets = classifier.classify_reference_facets(end - 1, end, &target);
            for (kind, selected) in [
                (
                    ReferenceKind::FieldRead,
                    matches!(
                        syntax,
                        AccessDisposition::Read | AccessDisposition::ReadWrite
                    ),
                ),
                (
                    ReferenceKind::FieldWrite,
                    matches!(
                        syntax,
                        AccessDisposition::Write | AccessDisposition::ReadWrite
                    ),
                ),
            ] {
                if !facets.undecided().contains(kind) {
                    decided += 1;
                    assert_eq!(
                        facets.known().contains(kind),
                        selected,
                        "{syntax:?} at {start}"
                    );
                    if kind == ReferenceKind::FieldWrite && selected {
                        writes += 1;
                    }
                }
            }
        }
        assert!(
            decided > 0 && writes > 0,
            "fixture must exercise decided field writes"
        );
    }
    #[test]
    fn csharp_initializer_rhs_facet_precision() {
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier;
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, Language};
        use brokk_bifrost_core::analyzer::usages::model::ReferenceKind;
        use brokk_bifrost_csharp_analysis::analyzer::csharp::CSharpAnalyzer;

        let source = r#"class C { void F() { var x = new C {
            Items = new[] { 1 }, Arr = new int[2], D = default, S = this, T = (1, 2),
            Lambda = () => 1, Conditional = b ? 1 : 2, Cast = (int)x,
            Interpolated = $"{x}", Nameof = nameof(x), Child = new Sub { X = 1 },
            Literal = 1, Identifier = v, Binary = a + b, Call = Foo()
        }; x.Arr = new int[2]; } }"#;
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("fixture.cs", source)
            .build();
        let file = project.file("fixture.cs");
        let analyzer = CSharpAnalyzer::new(project.project_dyn());
        let classifier = ReferenceSiteClassifier::new(&analyzer, &file).unwrap();
        let target = CodeUnit::new(file, CodeUnitType::Field, "C", "X");
        // #19780 tracks restoring precision for ordinary unnormalized RHS forms.
        for name in ["Items", "Arr", "D", "S", "T"] {
            let start = source.find(&format!("{name} =")).unwrap();
            let facets = classifier.classify_reference_facets(start, start + name.len(), &target);
            assert!(
                facets.undecided().contains(ReferenceKind::FieldRead),
                "{name}"
            );
            assert!(
                facets.undecided().contains(ReferenceKind::FieldWrite),
                "{name}"
            );
        }
        for name in [
            "Lambda",
            "Conditional",
            "Cast",
            "Interpolated",
            "Nameof",
            "Child",
            "Literal",
            "Identifier",
            "Binary",
            "Call",
        ] {
            let start = source.find(&format!("{name} =")).unwrap();
            let facets = classifier.classify_reference_facets(start, start + name.len(), &target);
            assert!(facets.known().contains(ReferenceKind::FieldWrite), "{name}");
            assert!(!facets.known().contains(ReferenceKind::FieldRead), "{name}");
            assert!(
                !facets.undecided().contains(ReferenceKind::FieldRead),
                "{name}"
            );
        }
        let start = source.rfind("Arr =").unwrap();
        let facets = classifier.classify_reference_facets(start, start + 3, &target);
        assert!(facets.known().contains(ReferenceKind::FieldWrite));
        assert!(!facets.undecided().contains(ReferenceKind::FieldRead));
    }
    #[test]
    #[hardwon("#19196: nested initializer member names read existing properties")]
    fn syntax_access_agrees_with_decided_csharp_field_facets() {
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier;
        use brokk_bifrost_analysis::analyzer::structural::syntax_access::{
            AccessDisposition, syntax_access_disposition,
        };
        use brokk_bifrost_core::analyzer::language_knowledge::{LanguageKnowledge, ParserFlavor};
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, Language};
        use brokk_bifrost_core::analyzer::usages::model::ReferenceKind;
        use brokk_bifrost_csharp::CSharpKnowledge;
        use brokk_bifrost_csharp_analysis::analyzer::csharp::CSharpAnalyzer;

        let source = "class C { int X; void F() { var a = this.X; this.X = 1; this.X += 1; M(out this.X); M(ref this.X); this.X++; ++this.X; this.X--; --this.X; (this.X, y) = t; this.X ??= 1; var c = new C { X = 1 }; var d = new C { Child = { X = 1 }, Items = { a, b }, Empty = { }, Other = new Sub { X = 1 } }; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("fixture.cs", source)
            .build();
        let file = project.file("fixture.cs");
        let analyzer = CSharpAnalyzer::new(project.project_dyn());
        let classifier = ReferenceSiteClassifier::new(&analyzer, &file).expect("C# facts");
        let target = CodeUnit::new(file, CodeUnitType::Field, "C", "X");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&CSharpKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut decided = 0;
        let mut writes = 0;
        let initializer_name = source.find("X = 1").unwrap();
        let positions = source
            .match_indices("this.X")
            .map(|(start, _)| (start, start + "this.X".len()))
            .chain(std::iter::once((initializer_name, initializer_name + 1)))
            .chain(
                ["Child = {", "Items = {", "Empty = {", "Other = new Sub"]
                    .into_iter()
                    .map(|text| {
                        let start = source.find(text).unwrap();
                        (start, start + text.find(' ').unwrap())
                    }),
            );
        for (start, end) in positions {
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, end)
                .unwrap();
            let syntax = syntax_access_disposition(Language::CSharp, node, source);
            let field_start = if source[start..end].starts_with("this.") {
                end - 1
            } else {
                start
            };
            let facets = classifier.classify_reference_facets(field_start, end, &target);
            if ["Child", "Items", "Empty"].contains(&&source[start..end]) {
                assert!(facets.undecided().contains(ReferenceKind::FieldRead));
                assert!(facets.undecided().contains(ReferenceKind::FieldWrite));
            }
            for (kind, selected) in [
                (
                    ReferenceKind::FieldRead,
                    matches!(
                        syntax,
                        AccessDisposition::Read | AccessDisposition::ReadWrite
                    ),
                ),
                (
                    ReferenceKind::FieldWrite,
                    matches!(
                        syntax,
                        AccessDisposition::Write | AccessDisposition::ReadWrite
                    ),
                ),
            ] {
                if !facets.undecided().contains(kind) {
                    decided += 1;
                    assert_eq!(
                        facets.known().contains(kind),
                        selected,
                        "{syntax:?} at {start}"
                    );
                    if kind == ReferenceKind::FieldWrite && selected {
                        writes += 1;
                    }
                }
            }
        }
        assert!(
            decided > 0 && writes > 0,
            "fixture must exercise decided field writes"
        );
    }
    #[test]
    fn syntax_access_agrees_with_decided_jsts_field_facets() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier;
        use brokk_bifrost_analysis::analyzer::structural::syntax_access::{
            AccessDisposition, syntax_access_disposition,
        };
        use brokk_bifrost_core::analyzer::language_knowledge::{LanguageKnowledge, ParserFlavor};
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, Language};
        use brokk_bifrost_core::analyzer::usages::model::ReferenceKind;
        use brokk_bifrost_js_ts::{JavascriptKnowledge, TypescriptKnowledge};
        use brokk_bifrost_js_ts_analysis::{JavascriptAnalyzer, TypescriptAnalyzer};

        let source = "class C { f() { this.x = 1; let a = this.x; this.x += 1; } }";
        for (language, filename) in [
            (Language::JavaScript, "fixture.js"),
            (Language::TypeScript, "fixture.ts"),
        ] {
            let project = crate::inline_project::InlineTestProject::with_language(language)
                .file(filename, source)
                .build();
            let file = project.file(filename);
            let analyzer: Box<dyn IAnalyzer> = match language {
                Language::JavaScript => Box::new(JavascriptAnalyzer::new(project.project_dyn())),
                Language::TypeScript => Box::new(TypescriptAnalyzer::new(project.project_dyn())),
                _ => unreachable!(),
            };
            let classifier =
                ReferenceSiteClassifier::new(analyzer.as_ref(), &file).expect("JS/TS facts");
            let target = CodeUnit::new(file, CodeUnitType::Field, "C", "x");
            let grammar = match language {
                Language::JavaScript => JavascriptKnowledge.parser_language(ParserFlavor::Default),
                Language::TypeScript => TypescriptKnowledge.parser_language(ParserFlavor::Default),
                _ => unreachable!(),
            };
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&grammar).unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut writes = 0;
            for (start, _) in source.match_indices("this.x") {
                let end = start + "this.x".len();
                let node = tree
                    .root_node()
                    .descendant_for_byte_range(start, end)
                    .unwrap();
                let syntax = syntax_access_disposition(language, node, source);
                let facets = classifier.classify_reference_facets(end - 1, end, &target);
                for (kind, selected) in [
                    (
                        ReferenceKind::FieldRead,
                        matches!(
                            syntax,
                            AccessDisposition::Read | AccessDisposition::ReadWrite
                        ),
                    ),
                    (
                        ReferenceKind::FieldWrite,
                        matches!(
                            syntax,
                            AccessDisposition::Write | AccessDisposition::ReadWrite
                        ),
                    ),
                ] {
                    if !facets.undecided().contains(kind) {
                        assert_eq!(
                            facets.known().contains(kind),
                            selected,
                            "{language:?} {syntax:?} at {start}"
                        );
                        if kind == ReferenceKind::FieldWrite && selected {
                            writes += 1;
                        }
                    }
                }
            }
            assert!(
                writes > 0,
                "{language:?} fixture must exercise decided writes"
            );
        }
    }
}
