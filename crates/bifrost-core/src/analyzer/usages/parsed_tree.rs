//! On-demand parsing for scans that own their tree for one file at a time.
//!
//! Source text, a tree-sitter grammar and `compute_line_starts` are all this
//! needs, so it sits beside the rest of the language-blind usages framework and
//! a language crate can parse a file without depending on
//! `brokk-bifrost-analysis`.

use crate::cancellation::CancellationToken;
use crate::text_utils::compute_line_starts;
use tree_sitter::{Language as TreeSitterLanguage, Parser, Tree};

pub struct ParsedTreeFile {
    pub source: String,
    pub tree: Tree,
    pub line_starts: Vec<usize>,
}

/// An owning handle to a parsed file. Implementations may retain a budgeted
/// memo entry for as long as the caller uses the file.
pub trait ParsedTreeHandle: Send + Sync {
    fn source(&self) -> &str;
    fn tree(&self) -> &Tree;
    fn line_starts(&self) -> &[usize];
}

impl ParsedTreeHandle for ParsedTreeFile {
    fn source(&self) -> &str {
        &self.source
    }
    fn tree(&self) -> &Tree {
        &self.tree
    }
    fn line_starts(&self) -> &[usize] {
        &self.line_starts
    }
}

impl ParsedTreeHandle for crate::analyzer::prepared_syntax::PreparedSyntaxTree {
    fn source(&self) -> &str {
        self.source()
    }
    fn tree(&self) -> &Tree {
        self.tree()
    }
    fn line_starts(&self) -> &[usize] {
        self.line_starts()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageParseFailure {
    /// The parser could not load the grammar. That is a build defect that
    /// fails every file, not a per-file omission.
    GrammarLoad,
    /// The parser refused this file's computed included ranges. It depends on
    /// one file, so a scan reports that file as omitted.
    IncludedRanges,
    Parse,
    Cancelled,
}

/// A grammar plus whatever that grammar alone cannot parse correctly.
///
/// Most languages parse the whole file, so [`ParseSpec::whole`] is the common
/// form. Two languages need more, and they need it at opposite ends of the
/// parse:
///
/// - C# cannot represent a preprocessor directive inside a declaration, so it
///   hides directive lines and inactive conditional branches *before* the
///   parse through tree-sitter included ranges ([`ParseSpec::restricted`],
///   issue #1803).
/// - Go's bundled grammar models `new` as a keyword whose argument must be a
///   type, which Go 1.26's `new(expr)` is not. Only a tree can say whether a
///   file contains that shape, so Go repairs *after* the parse
///   ([`ParseSpec::recovering`], issue #3325) and an intact file pays nothing.
///
/// Either way the handling travels with the grammar, so a scan cannot parse a
/// file differently from the declaration walk. Node offsets are unaffected:
/// included ranges select bytes of the original source, they do not move them.
#[derive(Clone, Copy)]
pub struct ParseSpec<'a> {
    language: &'a TreeSitterLanguage,
    included_ranges: Option<IncludedRangesFn>,
    reparse_grammar_gap: Option<ReparseGrammarGapFn>,
}

/// A language's pre-parse: the byte ranges of a source the parser may read, or
/// `None` when that source needs no restriction.
pub type IncludedRangesFn = fn(&str) -> Option<Vec<tree_sitter::Range>>;

/// A language's post-parse repair: a tree re-parsed around syntax the bundled
/// grammar cannot represent, or `None` when the first tree stands.
pub type ReparseGrammarGapFn = fn(&str, &Tree, Option<&CancellationToken>) -> Option<Tree>;

impl<'a> ParseSpec<'a> {
    /// Parse every byte of the file.
    pub fn whole(language: &'a TreeSitterLanguage) -> Self {
        Self {
            language,
            included_ranges: None,
            reparse_grammar_gap: None,
        }
    }

    /// Parse only the ranges `included_ranges` computes for the source. The
    /// function returns `None` when the file needs no restriction.
    pub fn restricted(language: &'a TreeSitterLanguage, included_ranges: IncludedRangesFn) -> Self {
        Self {
            language,
            included_ranges: Some(included_ranges),
            reparse_grammar_gap: None,
        }
    }

    /// Parse the whole file, then give `reparse_grammar_gap` the tree so the
    /// language can re-parse around syntax its grammar cannot represent. The
    /// function returns `None` when the first tree needs no repair.
    pub fn recovering(
        language: &'a TreeSitterLanguage,
        reparse_grammar_gap: ReparseGrammarGapFn,
    ) -> Self {
        Self {
            language,
            included_ranges: None,
            reparse_grammar_gap: Some(reparse_grammar_gap),
        }
    }

    pub fn language(&self) -> &'a TreeSitterLanguage {
        self.language
    }

    /// Parse `source` under this spec.
    pub fn parse(&self, source: &str) -> Option<Tree> {
        self.parse_result(source).ok()
    }

    fn parse_result(&self, source: &str) -> Result<Tree, UsageParseFailure> {
        let mut parser = Parser::new();
        parser
            .set_language(self.language)
            .map_err(|_| UsageParseFailure::GrammarLoad)?;
        if let Some(ranges) = self.included_ranges.and_then(|compute| compute(source)) {
            parser
                .set_included_ranges(&ranges)
                .map_err(|_| UsageParseFailure::IncludedRanges)?;
        }
        let tree = parser.parse(source, None).ok_or(UsageParseFailure::Parse)?;
        let repaired = self
            .reparse_grammar_gap
            .and_then(|reparse| reparse(source, &tree, None));
        Ok(repaired.unwrap_or(tree))
    }
}

/// An empty source is parsed like any other: every grammar accepts it and yields a
/// childless root, so the scan that walks it produces an exact empty result. It must
/// not be reported as an absent parse -- the completeness-tracking edge driver
/// (`build_edge_output_with_completeness`) treats a missing per-file result as an
/// omitted file and refuses to publish the graph, and an empty `__init__.py` is
/// ordinary Python.
pub fn parse_tree_sitter_source(source: String, spec: ParseSpec<'_>) -> Option<ParsedTreeFile> {
    parse_tree_sitter_source_result(source, spec).ok()
}

pub fn parse_tree_sitter_source_result(
    source: String,
    spec: ParseSpec<'_>,
) -> Result<ParsedTreeFile, UsageParseFailure> {
    let tree = spec.parse_result(source.as_str())?;
    let line_starts = compute_line_starts(&source);
    Ok(ParsedTreeFile {
        source,
        tree,
        line_starts,
    })
}

/// One reverse-usage candidate file after its source read and usage parse.
///
/// Every graph scanner acquires candidates through [`parse_usage_candidate`]
/// or [`parse_indexed_usage_candidate`], so a file that cannot be read or
/// parsed reaches the caller as a file-attributed omission instead of being
/// skipped (#17971). A scanner collects the omissions and finishes with
/// `GraphUsageOutcome::source_incomplete`, so the answer is not complete and
/// names the file. An omission also marks the current capture execution
/// dependent, so the answer is not reused. Cancellation is not an omission: it comes only from the
/// query's own token and takes the scanner's cancellation path.
pub enum UsageCandidateParse {
    Parsed(std::sync::Arc<dyn ParsedTreeHandle>),
    Omitted(crate::analyzer::usages::outcome::SourceAcquisitionFailure),
    Cancelled,
}

/// Parse a candidate whose source the caller read under its own read
/// authority (indexed bytes, a selected-view snapshot or a project read).
/// `source` is the read result; its error text is the omission detail.
pub fn parse_usage_candidate<I: crate::analyzer::CodeUnitIndex + ?Sized>(
    index: &I,
    file: &crate::analyzer::ProjectFile,
    source: Result<std::borrow::Cow<'_, str>, String>,
    spec_id: &'static str,
    spec: ParseSpec<'_>,
    cancellation: &CancellationToken,
) -> UsageCandidateParse {
    if cancellation.is_cancelled() {
        return UsageCandidateParse::Cancelled;
    }
    // A failed read or parse is operational: the incomplete answer must not
    // be retained as content and outlive the failure.
    let omitted = |detail: String| {
        UsageCandidateParse::Omitted(
            crate::analyzer::usages::outcome::SourceAcquisitionFailure::operational(
                file.clone(),
                detail,
            ),
        )
    };
    let source = match source {
        Ok(source) => source,
        Err(detail) => return omitted(detail),
    };
    match index.shared_usage_parse(file, source, spec_id, spec, cancellation) {
        Ok(parsed) => UsageCandidateParse::Parsed(parsed),
        Err(UsageParseFailure::Cancelled) => UsageCandidateParse::Cancelled,
        Err(UsageParseFailure::GrammarLoad) => {
            panic!("bundled tree-sitter grammar for {spec_id} must load")
        }
        Err(UsageParseFailure::IncludedRanges) => omitted(format!(
            "usage parser refused the included ranges for {spec_id}"
        )),
        Err(UsageParseFailure::Parse) => {
            omitted(format!("usage parse produced no tree for {spec_id}"))
        }
    }
}

/// Parse a candidate from the analyzer generation's indexed source. Missing
/// indexed bytes are an omission of that file.
pub fn parse_indexed_usage_candidate<I: crate::analyzer::CodeUnitIndex + ?Sized>(
    index: &I,
    file: &crate::analyzer::ProjectFile,
    spec_id: &'static str,
    spec: ParseSpec<'_>,
    cancellation: &CancellationToken,
) -> UsageCandidateParse {
    if cancellation.is_cancelled() {
        return UsageCandidateParse::Cancelled;
    }
    let source = index
        .indexed_source(file)
        .map(std::borrow::Cow::Owned)
        .ok_or_else(|| "indexed source unavailable".to_string());
    parse_usage_candidate(index, file, source, spec_id, spec, cancellation)
}
