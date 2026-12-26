//! The word set a malformed JVM file persists for the name tools (#21856).
//!
//! Two boundaries are pinned over every Java, Kotlin and Scala source under
//! `tests/fixtures`:
//!
//! * a declaration the parser produced is named by the last word run of its
//!   identifier, so that word is one of its file's words, unless the language
//!   synthesizes the name;
//! * the words of the parser leaves equal the words of the whole file text, so
//!   no scanner-owned byte range escapes the leaf walk.

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::structural::recovered_words::{tree_words, word_runs};
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;
use brokk_bifrost_jvm::kotlin::structural::KOTLIN_STRUCTURAL_SPEC;
use brokk_bifrost_jvm::scala::structural::SCALA_STRUCTURAL_SPEC;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Jvm {
    Java,
    Kotlin,
    Scala,
}

impl Jvm {
    fn of(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()? {
            "java" => Some(Self::Java),
            "kt" => Some(Self::Kotlin),
            "scala" => Some(Self::Scala),
            _ => None,
        }
    }

    fn spec(self) -> &'static dyn StructuralSpec {
        match self {
            Self::Java => &JAVA_STRUCTURAL_SPEC,
            Self::Kotlin => &KOTLIN_STRUCTURAL_SPEC,
            Self::Scala => &SCALA_STRUCTURAL_SPEC,
        }
    }

    fn parse(self, source: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        match self {
            Self::Java => parser.set_language(&tree_sitter_java::LANGUAGE.into()),
            Self::Kotlin => {
                parser.set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            }
            Self::Scala => {
                parser.set_language(&brokk_bifrost_jvm::scala::language::LANGUAGE.into())
            }
        }
        .expect("load grammar");
        parser.parse(source, None).expect("parse")
    }

    fn declared_identifiers(
        self,
        root: &Path,
        rel: &Path,
        source: &str,
        tree: &tree_sitter::Tree,
    ) -> Vec<String> {
        let file = ProjectFile::new(root.to_path_buf(), rel.to_path_buf());
        let parsed = match self {
            Self::Java => {
                brokk_bifrost_jvm::java::declarations::parse_java_file(&file, source, tree)
            }
            Self::Kotlin => {
                brokk_bifrost_jvm::kotlin::declarations::parse_kotlin_file(&file, source, tree)
            }
            Self::Scala => {
                brokk_bifrost_jvm::scala::declarations::parse_scala_file(&file, source, tree)
            }
        };
        let mut identifiers: Vec<String> = parsed
            .declarations()
            .iter()
            .map(|unit| unit.identifier().to_string())
            .collect();
        identifiers.sort();
        identifiers.dedup();
        identifiers
    }
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

fn jvm_fixtures() -> Vec<(Jvm, PathBuf)> {
    let mut stack = vec![fixture_root()];
    let mut files = Vec::new();
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).expect("read fixture directory") {
            let path = entry.expect("fixture entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if let Some(language) = Jvm::of(&path) {
                files.push((language, path));
            }
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    assert!(
        files.len() > 1000,
        "fixture walk found only {} files",
        files.len()
    );
    files
}

#[test]
fn declared_identifiers_are_words_of_their_file() {
    let root = fixture_root();
    let mut misses = BTreeSet::new();
    let mut checked = 0usize;
    for (language, path) in jvm_fixtures() {
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        let tree = language.parse(&source);
        if tree.root_node().has_error() {
            continue;
        }
        let rel = path.strip_prefix(&root).expect("fixture below root");
        let words: BTreeSet<_> = tree_words(tree.root_node(), &source, None)
            .expect("uncancelled walk")
            .into_iter()
            .map(String::from)
            .collect();
        for identifier in language.declared_identifiers(&root, rel, &source, &tree) {
            checked += 1;
            // A terminal without a word run is possible in every malformed file.
            let Some(last) = word_runs(&identifier).last() else {
                continue;
            };
            if !words.contains(last) && !language.spec().is_synthesized_name(&identifier) {
                misses.insert((
                    format!("{language:?}"),
                    identifier,
                    rel.display().to_string(),
                ));
            }
        }
    }
    assert!(
        checked > 5000,
        "only {checked} declared identifiers were checked"
    );
    assert!(
        misses.is_empty(),
        "declared identifiers whose last word run is not a word of the file and that the \
         language does not declare synthesized: {misses:#?}"
    );
}

/// Deterministic damage that makes a healthy source malformed in different
/// ways: a cut file, a missing opening brace, and a stray triple quote.
fn damaged_variants(source: &str) -> Vec<String> {
    let mut variants = Vec::new();
    let mut cut = source.len() / 2;
    while !source.is_char_boundary(cut) {
        cut += 1;
    }
    variants.push(source[..cut].to_string());
    if let Some(brace) = source.find('{') {
        variants.push(format!("{}{}", &source[..brace], &source[brace + 1..]));
    }
    let mut middle = source.len() / 2;
    while !source.is_char_boundary(middle) {
        middle += 1;
    }
    variants.push(format!("{}\"\"\"{}", &source[..middle], &source[middle..]));
    variants
}

#[test]
fn every_text_word_of_a_recovered_file_is_a_word_or_split_by_a_token_boundary() {
    let mut recovered = 0usize;
    let mut misses = Vec::new();
    for (language, path) in jvm_fixtures() {
        let Ok(original) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut sources = damaged_variants(&original);
        sources.push(original);
        for (variant, source) in sources.into_iter().enumerate() {
            let tree = language.parse(&source);
            if !tree.root_node().has_error() {
                continue;
            }
            recovered += 1;
            let words: BTreeSet<String> = tree_words(tree.root_node(), &source, None)
                .expect("uncancelled walk")
                .into_iter()
                .map(String::from)
                .collect();
            let mut boundaries = BTreeSet::new();
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                boundaries.insert(node.start_byte());
                boundaries.insert(node.end_byte());
                let mut cursor = node.walk();
                stack.extend(node.children(&mut cursor));
            }
            // A word of the whole text is missing only where a token boundary
            // cuts it (Kotlin `1L` is the leaves `1` and `L`). A word missing
            // without one is text no node owned.
            let mut start = None;
            for (offset, character) in source.char_indices().chain([(source.len(), ' ')]) {
                let in_word = character.is_alphanumeric() || character == '_';
                match (start, in_word) {
                    (None, true) => start = Some(offset),
                    (Some(from), false) => {
                        start = None;
                        let word = &source[from..offset];
                        let cut = boundaries.range(from + 1..offset).next().is_some();
                        if !words.contains(word) && !cut {
                            misses.push(format!(
                                "{} {language:?} variant {variant}: {word:?} at byte {from}",
                                path.display()
                            ));
                        }
                    }
                    _ => {}
                }
            }
            // Every stored word is a run, or a piece of a run, of the text.
            for word in &words {
                assert!(
                    source.contains(word.as_str()),
                    "{word:?} is not in {}",
                    path.display()
                );
            }
        }
    }
    assert!(
        recovered > 500,
        "only {recovered} recovered sources were walked"
    );
    assert!(misses.is_empty(), "words the leaf walk lost: {misses:#?}");
}

/// A letter run of a generated segment is covered when the language's
/// synthesized vocabulary holds it or a hexadecimal digest can (the rule the
/// name tools apply to pattern literals).
fn run_is_covered(spec: &dyn StructuralSpec, run: &str) -> bool {
    let run = run.to_ascii_lowercase();
    run.bytes().all(|byte| matches!(byte, b'a'..=b'f'))
        || spec
            .synthesized_name_vocabulary()
            .iter()
            .any(|word| word.to_ascii_lowercase().contains(&run))
}

fn uncovered_generated_runs(language: Jvm, root: &Path, rel: &Path, source: &str) -> Vec<String> {
    let tree = language.parse(source);
    let file = ProjectFile::new(root.to_path_buf(), rel.to_path_buf());
    let parsed = match language {
        Jvm::Java => brokk_bifrost_jvm::java::declarations::parse_java_file(&file, source, &tree),
        Jvm::Kotlin => {
            brokk_bifrost_jvm::kotlin::declarations::parse_kotlin_file(&file, source, &tree)
        }
        Jvm::Scala => {
            brokk_bifrost_jvm::scala::declarations::parse_scala_file(&file, source, &tree)
        }
    };
    let mut uncovered = Vec::new();
    for unit in parsed.declarations() {
        for segment in unit.fq_segment_texts() {
            // A written name may hold `$` (`foo_$eq`); only the shapes the
            // language itself calls synthesized are generated segments.
            if !segment.contains('$') || !language.spec().is_synthesized_name(&segment) {
                continue;
            }
            for run in segment
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|run| !run.is_empty())
            {
                if !run_is_covered(language.spec(), run) {
                    uncovered.push(format!("{run} in {segment}"));
                }
            }
        }
    }
    uncovered
}

/// A name pattern can match any letter of an identity the analyzers generate for
/// a local, anonymous, lambda or enum-body declaration, so the negative proof
/// must cover every letter run those generators emit. The vocabulary is built
/// from the generators' own constants; this test generates real identities and
/// fails when a generator emits a run the vocabulary lacks.
#[test]
fn generated_identity_segments_are_covered_by_the_vocabulary() {
    let samples = [
        (
            Jvm::Java,
            "p/Outer.java",
            "package p;\nclass Outer {\n  void run() {\n    class Local {}\n    Runnable a = new Runnable() { public void run() {} };\n    Runnable l = () -> {};\n  }\n  enum E { A { void f() {} } }\n}\n",
        ),
        (
            Jvm::Scala,
            "p/Outer.scala",
            "package p\nclass Outer {\n  def run(): Unit = {\n    val x = new Runnable { def run(): Unit = () }\n  }\n}\nobject Top { val a = new Runnable { def run(): Unit = () } }\nclass Plain { val b = new Runnable { def run(): Unit = () } }\n",
        ),
        (
            Jvm::Kotlin,
            "p/Outer.kt",
            "package p\nclass Outer {\n  fun run() {\n    val x = object : Runnable { override fun run() {} }\n  }\n}\n",
        ),
    ];
    let root = std::env::temp_dir();
    for (language, rel, source) in samples {
        let file = ProjectFile::new(root.clone(), PathBuf::from(rel));
        let tree = language.parse(source);
        let parsed = match language {
            Jvm::Java => {
                brokk_bifrost_jvm::java::declarations::parse_java_file(&file, source, &tree)
            }
            Jvm::Kotlin => {
                brokk_bifrost_jvm::kotlin::declarations::parse_kotlin_file(&file, source, &tree)
            }
            Jvm::Scala => {
                brokk_bifrost_jvm::scala::declarations::parse_scala_file(&file, source, &tree)
            }
        };
        let generated: Vec<String> = parsed
            .declarations()
            .iter()
            .flat_map(|unit| unit.fq_segment_texts())
            .filter(|segment| segment.contains('$'))
            .collect();
        if language != Jvm::Kotlin {
            assert!(
                generated.iter().any(|segment| segment.contains("decl:v1:")),
                "{language:?} produced no owner-scoped generated identity: {generated:?}"
            );
        }
        let uncovered = uncovered_generated_runs(language, &root, Path::new(rel), source);
        assert!(
            uncovered.is_empty(),
            "{language:?} generated letter runs the synthesized vocabulary does not cover: \
             {uncovered:#?} (segments {generated:#?})"
        );
    }
}

#[test]
fn generated_identity_segments_of_the_fixture_corpus_are_covered() {
    let root = fixture_root();
    let mut uncovered = BTreeSet::new();
    for (language, path) in jvm_fixtures() {
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        let rel = path.strip_prefix(&root).expect("fixture below root");
        for run in uncovered_generated_runs(language, &root, rel, &source) {
            uncovered.insert(format!("{language:?}: {run}"));
        }
    }
    assert!(uncovered.is_empty(), "{uncovered:#?}");
}
