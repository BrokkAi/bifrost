//! What a name tool owes when a JVM file may have lost a declaration (#21856).
//!
//! Error recovery can drop a declaration from a file's rows without a trace, so
//! a name tool that finds nothing may report absence only when no malformed
//! file could hold the name. A malformed JVM file persists the distinct words
//! of its parse tree (`source_structural_recovered_words`). This module turns a
//! queried name, or a symbol pattern, into the question "which malformed file
//! could hold it", asks each JVM provider, and records the least-path answer as
//! a `SemanticEvidenceGap` that names the file. The reason keeps positive
//! answers: a gap says the answer set may be larger, never that it is wrong.
//!
//! The contract is a sound over-approximation. A name-tool answer is complete
//! only if no malformed or refused file could hold a match the tool can
//! return. The answer may stay incomplete more often than strictly needed:
//! precision is traded for never reporting a lost declaration as absent. The
//! known broadening cases are:
//! - a language-wide gap (an unpublished source inventory, a build or adopted
//!   input) and a directory-level refusal or omission make every lookup of the
//!   language incomplete, because any file may sit behind them;
//! - a refused source that names one concrete file counts unless the search
//!   cannot return that file (a test path under a search without tests);
//! - a name matches a malformed file by a terminal's last word or any word
//!   in its last parsed segment; a file containing one of those words is
//!   named, and some synthesized or numeric names admit every malformed file;
//! - a pattern matches by the letter runs of its required literals, so a
//!   short literal, a run of hexadecimal letters (a generated digest), and a
//!   pattern with no required literal name many files;
//! - a name with a dotted prefix that names a file counts as that file only
//!   when the file holds the name; otherwise the whole workspace is covered;
//! - a dirty or overlay file whose live parse recovered anything makes every
//!   name of its language possible, and only the least-path witness is named.
//!
//! Every approximation here only widens the set of files named, never narrows
//! it:
//! - an exact name is possible when the file contains a terminal's last word
//!   or a word from its last parsed segment; wordless, numeric-ended and
//!   synthesized terminals admit every malformed file;
//! - a pattern is possible in a file when every ASCII letter run of its
//!   required literals is a case-insensitive substring of a word of the file or
//!   of the language's synthesized vocabulary.

use crate::analyzer::i_analyzer::{
    SearchSymbolPatternBatch, current_query_cancellation, declaration_inventory_gap,
};
use crate::analyzer::selected_source_gaps::{
    RefusedSource, RefusedSourceClass, record_refused_source_read, refused_source_covers_scope,
    reverse_source_inventory_with_cancellation,
};
use crate::analyzer::structural::provider::StructuralFactProvider;
use crate::analyzer::symbol_lookup::{parse_symbol_path, query_terminals};
use crate::analyzer::{IAnalyzer, Language, ProjectFile, QueryReadIncomplete};
use brokk_bifrost_core::analyzer::structural::recovered_words::word_runs;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::cancellation::{CancellationToken, is_cancelled_at_checkpoint};
use brokk_bifrost_core::gitblob::BlobKey;
use std::collections::BTreeSet;

const JVM_LANGUAGES: [Language; 3] = [Language::Java, Language::Kotlin, Language::Scala];

/// What a provider is asked about one query.
#[derive(Clone, Copy)]
pub enum MalformedNameQuery<'a> {
    /// The terminal segments of every reading the positive resolver seeks.
    Terminals(&'a [String]),
    /// The required-literal sets of a pattern batch, one set per pattern, or
    /// `None` when some pattern has no required literal. A file the search
    /// drops whatever it holds (`admits_file` is false) cannot hide a result.
    Patterns(Option<&'a [Vec<String>]>, &'a dyn Fn(&ProjectFile) -> bool),
}

/// A provider's answer to a [`MalformedNameQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedNameOutcome {
    /// No file of the provider's language could hold a matching declaration.
    NoWitness,
    /// The least-path file that could.
    Witness(ProjectFile),
    /// The provider could not read its malformed-file words; the cause is
    /// already recorded on the request.
    Unavailable,
    Cancelled,
}

/// Record, on the open query scope, the least-path malformed JVM file that
/// could hold a declaration named like `input`, and every source gap that
/// hides a JVM language wholesale.
///
/// `anchor` narrows the question to one file, for a lookup that already named
/// the file it resolves in.
pub fn record_name_coverage(analyzer: &dyn IAnalyzer, input: &str, anchor: Option<&ProjectFile>) {
    if input.trim().is_empty() {
        return;
    }
    record_coverage(analyzer, anchor, |language| {
        let terminals: Vec<String> = query_terminals(language, input).into_iter().collect();
        (!terminals.is_empty()).then_some(terminals)
    });
}

/// [`record_name_coverage`] for a lookup scoped to the file named by the
/// workspace-relative `anchor`. The scope is that file even when no workspace
/// file has the name (a mistyped path, a file of another language): the lookup
/// answers a miss for that file alone, and no other file's doubt matters to it.
pub fn record_anchored_name_coverage(analyzer: &dyn IAnalyzer, input: &str, anchor: &str) {
    record_scoped_name_coverage(analyzer, input, &NameScope::of_anchor(analyzer, anchor));
}

fn record_scoped_name_coverage(analyzer: &dyn IAnalyzer, input: &str, scope: &NameScope) {
    match scope {
        NameScope::Workspace => record_name_coverage(analyzer, input, None),
        NameScope::File(file) => record_name_coverage(analyzer, input, Some(file)),
        // A path that cannot name a workspace file cannot hold the name.
        NameScope::Nowhere => {}
    }
}

/// Where a name lookup asked about its name.
#[derive(Debug, Clone)]
enum NameScope {
    Workspace,
    File(ProjectFile),
    Nowhere,
}

impl NameScope {
    fn of_anchor(analyzer: &dyn IAnalyzer, anchor: &str) -> Self {
        match brokk_bifrost_core::path_utils::native_workspace_rel_path(anchor) {
            Some(rel) => Self::File(ProjectFile::new(analyzer.project().root(), rel)),
            None => Self::Nowhere,
        }
    }
}

/// What a name resolver found, with the question it answered: the name and the
/// scope (the whole workspace, or one anchor file).
///
/// A resolver never records malformed-file coverage itself, because a probe or a
/// diagnostic call would then leak coverage into the tool answer. The caller
/// states what the result is for, and that is the only way to read it:
/// [`answer`](Self::answer) when the result is what the tool returns (the
/// coverage the question owes is recorded), [`probe`](Self::probe) when a later
/// stage or a diagnostic note consumes it (nothing is owed). Every probe is
/// findable with `grep '\.probe()'`.
#[derive(Debug)]
#[must_use = "a name lookup must be consumed by answer(analyzer), when its result is what the tool returns, or probe(), when a later stage or a diagnostic uses it"]
pub struct NameLookup<T> {
    result: T,
    name: String,
    scope: NameScope,
}

impl<T> NameLookup<T> {
    /// A lookup of `name` over the whole workspace.
    pub fn workspace(result: T, name: &str) -> Self {
        Self {
            result,
            name: name.to_owned(),
            scope: NameScope::Workspace,
        }
    }

    /// A lookup of `name` scoped to the file the workspace-relative `anchor`
    /// names, whether or not such a file exists.
    pub fn anchored(result: T, name: &str, analyzer: &dyn IAnalyzer, anchor: &str) -> Self {
        Self {
            result,
            name: name.to_owned(),
            scope: NameScope::of_anchor(analyzer, anchor),
        }
    }

    /// A result no name question produced (a path error, say): it owes nothing.
    pub fn unasked(result: T) -> Self {
        Self {
            result,
            name: String::new(),
            scope: NameScope::Nowhere,
        }
    }

    /// The same question about a derived result.
    pub fn map<U>(self, change: impl FnOnce(T) -> U) -> NameLookup<U> {
        NameLookup {
            result: change(self.result),
            name: self.name,
            scope: self.scope,
        }
    }

    /// [`map`](Self::map) with a step that can stop.
    pub fn try_map<U, E>(self, change: impl FnOnce(T) -> Result<U, E>) -> Result<NameLookup<U>, E> {
        Ok(NameLookup {
            result: change(self.result)?,
            name: self.name,
            scope: self.scope,
        })
    }

    /// One bit of the result, for control flow such as "try another resolver
    /// when this one found nothing". It does not release the result.
    pub fn is(&self, test: impl FnOnce(&T) -> bool) -> bool {
        test(&self.result)
    }

    /// The result is what the tool returns: record the coverage its question owes.
    pub fn answer(self, analyzer: &dyn IAnalyzer) -> T {
        record_scoped_name_coverage(analyzer, &self.name, &self.scope);
        self.result
    }

    /// A stage whose miss a later stage supersedes: the result is the tool's
    /// answer when `answered` holds (the coverage is recorded), and a probe
    /// otherwise.
    pub fn answer_if(self, analyzer: &dyn IAnalyzer, answered: impl FnOnce(&T) -> bool) -> T {
        if answered(&self.result) {
            self.answer(analyzer)
        } else {
            self.probe()
        }
    }

    /// A later stage or a diagnostic note consumes the result: nothing is owed.
    pub fn probe(self) -> T {
        self.result
    }
}

/// Record the coverage a symbol pattern batch needs: the malformed JVM files
/// whose words the batch's required literals fit. A batch with no compiled
/// pattern matches nothing, so it owes nothing. `admits_file` says which files
/// the search can return a declaration from.
pub fn record_pattern_coverage(
    analyzer: &dyn IAnalyzer,
    batch: &SearchSymbolPatternBatch,
    admits_file: &dyn Fn(&ProjectFile) -> bool,
    cancellation: Option<&CancellationToken>,
) {
    if !batch.has_compiled_patterns() {
        return;
    }
    let languages = answering_jvm_languages(analyzer, None);
    if languages.is_empty() {
        return;
    }
    let literals = batch.required_storage_literals();
    let cancellation = effective_cancellation(analyzer, cancellation);
    for provider in jvm_providers(analyzer, &languages) {
        let outcome = provider.malformed_name_witness(
            &MalformedNameQuery::Patterns(literals, admits_file),
            None,
            &cancellation,
        );
        if !record_outcome(analyzer, outcome) {
            return;
        }
    }
    record_source_gaps(analyzer, None, &languages, admits_file, &cancellation);
}

fn record_coverage(
    analyzer: &dyn IAnalyzer,
    anchor: Option<&ProjectFile>,
    terminals_of: impl Fn(Language) -> Option<Vec<String>>,
) {
    let languages = answering_jvm_languages(analyzer, anchor);
    if languages.is_empty() {
        return;
    }
    let cancellation = effective_cancellation(analyzer, None);
    for provider in jvm_providers(analyzer, &languages) {
        let Some(terminals) = terminals_of(provider.structural_language()) else {
            continue;
        };
        let outcome = provider.malformed_name_witness(
            &MalformedNameQuery::Terminals(&terminals),
            anchor,
            &cancellation,
        );
        if !record_outcome(analyzer, outcome) {
            return;
        }
    }
    record_source_gaps(analyzer, anchor, &languages, &|_| true, &cancellation);
}

/// The token coverage honors: the caller's explicit one, else the analyzer's
/// active query, else the one the thread's query scope carries (an analyzer
/// that keeps no query contexts still runs inside the tool's scope). Only a
/// caller with no token anywhere gets an uncancellable default.
fn effective_cancellation(
    analyzer: &dyn IAnalyzer,
    explicit: Option<&CancellationToken>,
) -> CancellationToken {
    explicit
        .cloned()
        .or_else(|| analyzer.active_query_cancellation())
        .or_else(current_query_cancellation)
        .unwrap_or_default()
}

/// The JVM languages that can answer a question: those the workspace has,
/// and, for an anchored question, only the language the anchor file dispatches
/// to. A workspace without one (a JS/TS-only repository, a non-JVM anchor)
/// owes no JVM coverage and does no JVM work.
fn answering_jvm_languages(
    analyzer: &dyn IAnalyzer,
    anchor: Option<&ProjectFile>,
) -> Vec<Language> {
    let present = analyzer.languages();
    let answering = anchor.map(|anchor| analyzer.file_dispatch_language(anchor));
    JVM_LANGUAGES
        .into_iter()
        .filter(|language| present.contains(language))
        .filter(|language| answering.is_none_or(|answering| answering == *language))
        .collect()
}

fn jvm_providers<'a>(
    analyzer: &'a dyn IAnalyzer,
    languages: &[Language],
) -> Vec<&'a dyn StructuralFactProvider> {
    analyzer
        .structural_fact_providers()
        .into_iter()
        .filter(|provider| languages.contains(&provider.structural_language()))
        .collect()
}

/// Records what the provider found. Returns false once the request is
/// cancelled: the answer is then incomplete, and no further coverage is read.
fn record_outcome(analyzer: &dyn IAnalyzer, outcome: MalformedNameOutcome) -> bool {
    match outcome {
        MalformedNameOutcome::NoWitness | MalformedNameOutcome::Unavailable => true,
        MalformedNameOutcome::Witness(file) => {
            analyzer.record_query_incomplete(declaration_inventory_gap(&file));
            true
        }
        MalformedNameOutcome::Cancelled => {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            false
        }
    }
}

/// A refused or unpublished JVM source hides declarations of its language
/// wholesale. It never parsed, so it has no words to match: it stays global for
/// the language it belongs to, not for the whole JVM family. An anchored
/// lookup is answered by the language the anchor file dispatches to, so only
/// that language contributes gaps. A gap that names a path matters to it only
/// when the path is the anchor or a directory above it. A refusal that names
/// one concrete file the search could not return anyway (`admits_file` is
/// false, a test file under a production search) owes nothing; a directory,
/// language-wide or unpublished gap stays, since any file may sit behind it.
fn record_source_gaps(
    analyzer: &dyn IAnalyzer,
    anchor: Option<&ProjectFile>,
    languages: &[Language],
    admits_file: &dyn Fn(&ProjectFile) -> bool,
    cancellation: &CancellationToken,
) {
    debug_assert!(!languages.is_empty());
    let present = analyzer.languages();
    let Ok(sources) = reverse_source_inventory_with_cancellation(analyzer, Some(cancellation))
    else {
        analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
        return;
    };
    let hides = |source: &RefusedSource, language: Language| {
        refused_source_covers_scope(
            source,
            source.owner.unwrap_or(language),
            &[language],
            &present,
            |_| true,
        )
    };
    for source in &sources {
        if cancellation.is_cancelled() {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            return;
        }
        if !languages.iter().any(|&language| hides(source, language)) {
            continue;
        }
        // `Path::starts_with` compares whole components, so `linked` covers
        // `linked/Foo.java` and not `linkedx/Foo.java`.
        if anchor.is_some_and(|anchor| {
            !source.is_unattributable() && !anchor.rel_path().starts_with(source.file.rel_path())
        }) {
            continue;
        }
        if !source.bypasses_path_scope()
            && !source.is_unattributable()
            && !admits_file(&source.file)
        {
            continue;
        }
        let reason = match source.class {
            RefusedSourceClass::UnpublishedSource => {
                QueryReadIncomplete::SemanticEvidenceUnavailable(source.message().into())
            }
            RefusedSourceClass::Content(_)
            | RefusedSourceClass::PathEvidenceDenial
            | RefusedSourceClass::ListingOmission => {
                QueryReadIncomplete::SemanticEvidenceGap(source.message().into())
            }
        };
        // The gap changes the answer, so a reused answer must verify it: a
        // content refusal records its exact blob, and a path-only gap makes
        // the capture unattributed.
        record_refused_source_read(analyzer, source);
        analyzer.record_query_incomplete(reason);
    }
    // A stop that arrived during the last item is still a stop.
    if cancellation.is_cancelled() {
        analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
    }
}

/// Seek a terminal's last word and every word of its last parsed segment.
/// A wordless terminal, a numeric last word in either reading, or a
/// synthesized shape admits every malformed file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TerminalWords {
    pub words: BTreeSet<String>,
    pub always: bool,
}

pub fn terminal_words(spec: &dyn StructuralSpec, terminals: &[String]) -> TerminalWords {
    let mut found = TerminalWords::default();
    for terminal in terminals {
        let last = word_runs(terminal).last();
        found.always |= last.is_none_or(|word| word.bytes().all(|byte| byte.is_ascii_digit()));
        if let Some(word) = last {
            found.words.insert(word.to_owned());
        }
        if let Some(segment) = parse_symbol_path(spec.language(), terminal).last() {
            let mut segment_last = None;
            for word in word_runs(segment) {
                found.words.insert(word.to_owned());
                segment_last = Some(word);
            }
            found.always |=
                segment_last.is_some_and(|word| word.bytes().all(|byte| byte.is_ascii_digit()));
        }
        found.always |= spec.is_synthesized_name(terminal);
    }
    found
}

/// Generated declaration identities carry a lower-case hexadecimal digest
/// (`owner$decl:v1:<digest>$anon$0`, `$file$<digest>$anon$0`). The digest is
/// in no file's words, yet a pattern can match inside it, so a run made only of
/// hexadecimal letters is possible in every malformed file of a language that
/// generates such identities.
fn could_be_digest_letters(run: &str) -> bool {
    run.bytes().all(|byte| matches!(byte, b'a'..=b'f'))
}

/// The blobs of `vocabulary` that could hold a declaration one of the patterns
/// with these required-literal sets matches, or `None` when `cancellation`
/// fired first. It polls before each blob and inside [`pattern_admits`], so a
/// large cache of malformed blobs, or one blob with a large vocabulary, stops
/// at the next checkpoint instead of finishing the filter.
pub fn admitted_blobs(
    spec: &dyn StructuralSpec,
    literals: &[Vec<String>],
    vocabulary: Vec<(BlobKey, Vec<Box<str>>)>,
    cancellation: &CancellationToken,
) -> Option<Vec<BlobKey>> {
    let mut admitted = Vec::new();
    for (blob, words) in vocabulary {
        if cancellation.is_cancelled() {
            return None;
        }
        if pattern_admits(spec, literals, &words, cancellation)? {
            admitted.push(blob);
        }
    }
    Some(admitted)
}

/// Whether a malformed file with `words` could hold a declaration any of the
/// patterns with these required-literal sets matches; `None` when
/// `cancellation` fired first (never a partial `false`).
///
/// Each required literal occurs in the fully qualified name a pattern matches,
/// which joins words of the file (package, owners, the declared name), so every
/// ASCII letter run of it must be a case-insensitive substring of some word. A
/// word with a non-ASCII character counts as containing every run: Unicode
/// case folding (the Kelvin sign) can match an ASCII letter. A pattern without a
/// letter run admits the file. The fixed
/// words of generated identities come from the language's
/// `synthesized_name_vocabulary`, and a run of hexadecimal letters may sit in a
/// generated digest.
pub fn pattern_admits(
    spec: &dyn StructuralSpec,
    patterns: &[Vec<String>],
    words: &[Box<str>],
    cancellation: &CancellationToken,
) -> Option<bool> {
    let mut lowered: Vec<String> = Vec::with_capacity(words.len());
    for (index, word) in words.iter().enumerate() {
        if is_cancelled_at_checkpoint(Some(cancellation), index) {
            return None;
        }
        lowered.push(word.to_ascii_lowercase());
    }
    lowered.extend(
        spec.synthesized_name_vocabulary()
            .iter()
            .map(|word| word.to_ascii_lowercase()),
    );
    let non_ascii = words.iter().any(|word| !word.is_ascii());
    for literals in patterns {
        let runs: Vec<String> = literals
            .iter()
            .flat_map(|literal| literal.split(|c: char| !c.is_ascii_alphabetic()))
            .filter(|run| !run.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        let mut every_run_possible = true;
        for run in &runs {
            if non_ascii || could_be_digest_letters(run) {
                continue;
            }
            let mut found = false;
            for (index, word) in lowered.iter().enumerate() {
                if is_cancelled_at_checkpoint(Some(cancellation), index) {
                    return None;
                }
                if word.contains(run.as_str()) {
                    found = true;
                    break;
                }
            }
            if !found {
                every_run_possible = false;
                break;
            }
        }
        if every_run_possible {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;
    use brokk_bifrost_test_macros::hardwon;
    use git2::Oid;

    fn blob(index: usize) -> BlobKey {
        BlobKey::unvaried(
            Oid::from_str(&format!("{index:040x}")).expect("a 40-digit hexadecimal oid"),
            "java",
        )
    }

    fn words(count: usize) -> Vec<Box<str>> {
        (0..count)
            .map(|index| format!("w{index}x").into())
            .collect()
    }

    fn lost_name() -> Vec<Vec<String>> {
        vec![vec!["lostName".to_string()]]
    }

    /// The pattern filter runs after the vocabulary read and over every
    /// malformed blob of the cache, so it must stop at the caller's deadline:
    /// a cancelled filter answers `None` (the caller reports `Cancelled`), never
    /// a partial list, and the same filter on an uncancelled token still
    /// completes.
    #[test]
    #[hardwon("#21856: the pattern filter over malformed blobs never polled cancellation")]
    fn the_pattern_filter_stops_at_cancellation_and_a_retry_completes() {
        let many: Vec<_> = (0..10_000).map(|index| (blob(index), words(3))).collect();
        let token = CancellationToken::cancel_after_checks_for_test(5);
        assert_eq!(
            admitted_blobs(&JAVA_STRUCTURAL_SPEC, &lost_name(), many.clone(), &token),
            None,
            "many non-matching blobs"
        );
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(
            admitted_blobs(
                &JAVA_STRUCTURAL_SPEC,
                &lost_name(),
                many,
                &CancellationToken::default()
            ),
            Some(Vec::new()),
            "an uncancelled retry finishes with no match"
        );

        let large = words(100_000);
        let token = CancellationToken::cancel_after_checks_for_test(3);
        assert_eq!(
            pattern_admits(&JAVA_STRUCTURAL_SPEC, &lost_name(), &large, &token),
            None,
            "one large non-matching vocabulary"
        );
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(
            pattern_admits(
                &JAVA_STRUCTURAL_SPEC,
                &lost_name(),
                &large,
                &CancellationToken::default()
            ),
            Some(false),
            "an uncancelled retry finishes with no match"
        );
    }
}
