//! Syntax readers for exact, explicitly supplied Go build-file snapshots.
//!
//! These are ecosystem syntax records, not a dependency inventory or an MVS
//! resolution. A require version is a declared minimum, a checksum is only an
//! integrity observation, and a replacement is a source relation. Adapters
//! must preserve those distinctions in the shared dependency-evidence contract.
//! No reader performs I/O, starts Go, or retains state between calls.

mod integrity;
pub use integrity::{
    GoChecksumDocument, GoChecksumEntry, GoChecksumTarget, GoVendorDocument, GoVendorModule,
    GoVendorReplacement, parse_go_sum, parse_vendor_modules,
};

use std::cell::RefCell;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::packages::{GoModToken, valid_go_module_path};
use crate::version::numeric;

/// Limits apply to one supplied document, before allocating its token stream.
#[derive(Debug, Clone, Copy)]
pub struct BuildFileLimits {
    pub max_bytes: usize,
    pub max_tokens: usize,
    pub max_entries: usize,
}

impl Default for BuildFileLimits {
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_tokens: 1_000_000,
            max_entries: 100_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildFileIssueKind {
    Malformed,
    Unsupported,
    Duplicate,
    Conflict,
    ByteLimit,
    TokenLimit,
    EntryLimit,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFileIssue {
    pub kind: BuildFileIssueKind,
    /// Half-open byte offsets into the exact supplied document.
    pub range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFileAtom {
    /// Decoded lexical value; versions are never normalized or coerced.
    pub value: String,
    pub range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoDirective {
    Module(BuildFileAtom),
    Require {
        module: BuildFileAtom,
        version: BuildFileAtom,
        /// Exact `// indirect` annotation, if present.
        indirect: Option<Range<usize>>,
    },
    Replace {
        module: BuildFileAtom,
        version: Option<BuildFileAtom>,
        source: BuildFileAtom,
        source_version: Option<BuildFileAtom>,
        /// A local source has no established version, even if its module name
        /// resembles the original dependency.
        local: bool,
    },
    Exclude {
        module: BuildFileAtom,
        version: BuildFileAtom,
    },
    Go(BuildFileAtom),
    Toolchain(BuildFileAtom),
    Use(BuildFileAtom),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoDirectiveEntry {
    pub directive: GoDirective,
    /// The directive keyword, including the keyword of a surrounding block.
    pub keyword_range: Range<usize>,
    /// Exact argument line; for a direct directive also includes the keyword.
    pub range: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildDocument {
    pub entries: Vec<GoDirectiveEntry>,
    pub issues: Vec<BuildFileIssue>,
}

impl GoBuildDocument {
    /// Completeness of supported declaration syntax, never graph selection.
    pub fn complete(&self) -> bool {
        self.issues.is_empty()
    }

    /// The module's Go language version; a `go.mod` without a `go` line reads
    /// as Go 1.16. `None` when an admitted spelling, such as `1.23.0rc1`,
    /// has no Go release ordering.
    pub fn go_language_version(&self) -> Option<crate::version::GoToolchainVersion> {
        let text = self
            .entries
            .iter()
            .find_map(|entry| match &entry.directive {
                GoDirective::Go(version) => Some(version.value.as_str()),
                _ => None,
            })
            .unwrap_or("1.16");
        crate::version::GoToolchainVersion::parse(text).ok()
    }
}

#[derive(Debug)]
pub(crate) struct SpannedToken {
    pub kind: GoModToken,
    pub range: Range<usize>,
    // Comments are attached to the next newline (or final EOF marker), so the
    // legacy module recognizer consumes the same token kinds as before.
    comment: Option<Range<usize>>,
}

/// The existing go.mod lexer, now shared by identity and evidence readers.
pub(crate) fn lex(
    contents: &str,
    limits: &BuildFileLimits,
    cancelled: &impl Fn() -> bool,
) -> Result<Vec<SpannedToken>, BuildFileIssue> {
    if contents.len() > limits.max_bytes {
        return Err(issue(BuildFileIssueKind::ByteLimit, 0..contents.len()));
    }
    let mut tokens = Vec::new();
    let mut offset = 0;
    let mut comment = None;
    while offset < contents.len() {
        if cancelled() {
            return Err(issue(BuildFileIssueKind::Cancelled, offset..offset));
        }
        let start = offset;
        let character = contents[offset..].chars().next().expect("in-bounds UTF-8");
        let kind = match character {
            ' ' | '\t' | '\r' => {
                offset += character.len_utf8();
                continue;
            }
            '\n' => {
                offset += 1;
                GoModToken::Newline
            }
            '/' if contents[offset..].starts_with("//") => {
                while offset < contents.len() && contents.as_bytes()[offset] != b'\n' {
                    if cancelled() {
                        return Err(issue(BuildFileIssueKind::Cancelled, start..offset));
                    }
                    offset += contents[offset..]
                        .chars()
                        .next()
                        .expect("in-bounds UTF-8")
                        .len_utf8();
                }
                comment = Some(start..offset);
                continue;
            }
            '(' => {
                offset += 1;
                GoModToken::LeftParen
            }
            ')' => {
                offset += 1;
                GoModToken::RightParen
            }
            '"' | '`' => {
                let kind = quoted_atom(contents, &mut offset, cancelled)?;
                // Go's lexer stops at a raw line break inside a string.
                if contents[start..offset].contains('\n') {
                    return Err(issue(BuildFileIssueKind::Malformed, start..offset));
                }
                kind
            }
            '[' | ']' | '{' | '}' | ',' => {
                offset += 1;
                GoModToken::Identifier(character.to_string())
            }
            _ => {
                while offset < contents.len() {
                    if cancelled() {
                        return Err(issue(BuildFileIssueKind::Cancelled, start..offset));
                    }
                    let character = contents[offset..].chars().next().expect("in-bounds UTF-8");
                    if matches!(
                        character,
                        ' ' | '\t' | '\r' | '\n' | '(' | ')' | '[' | ']' | '{' | '}' | ','
                    ) || contents[offset..].starts_with("//")
                    {
                        break;
                    }
                    // Go refuses a block comment anywhere a token could begin
                    // or continue, after the `//` test above.
                    if contents[offset..].starts_with("/*") {
                        return Err(issue(BuildFileIssueKind::Malformed, offset..offset + 2));
                    }
                    // A rune newer than Unicode 13.0 is left to the
                    // declaration readers: Go 1.21 and later lex it, so the
                    // module identity reader keeps the module path.
                    if unlexable_rune(character) == Some(BuildFileIssueKind::Malformed) {
                        return Err(issue(
                            BuildFileIssueKind::Malformed,
                            offset..offset + character.len_utf8(),
                        ));
                    }
                    offset += character.len_utf8();
                }
                assert!(offset > start, "go.mod scanner must make progress");
                GoModToken::Identifier(contents[start..offset].to_owned())
            }
        };
        if tokens.len() >= limits.max_tokens {
            return Err(issue(BuildFileIssueKind::TokenLimit, start..offset));
        }
        let trailing_comment = if matches!(kind, GoModToken::Newline) {
            comment.take()
        } else {
            None
        };
        tokens.push(SpannedToken {
            kind,
            range: start..offset,
            comment: trailing_comment,
        });
    }
    if comment.is_some() {
        if tokens.len() >= limits.max_tokens {
            return Err(issue(BuildFileIssueKind::TokenLimit, offset..offset));
        }
        tokens.push(SpannedToken {
            kind: GoModToken::Newline,
            range: offset..offset,
            comment,
        });
    }
    Ok(tokens)
}

fn issue(kind: BuildFileIssueKind, range: Range<usize>) -> BuildFileIssue {
    BuildFileIssue { kind, range }
}

/// Why Go's modfile lexer, which reads an identifier rune only if
/// `!unicode.IsSpace(r) && unicode.IsPrint(r)`, would not read `character`.
///
/// This is a lookup in Unicode tables, not syntax parsing. Go's tables follow
/// its release: Unicode 13.0 for Go 1.20, the oldest release Bifrost
/// documents, 15.0 for Go 1.21 to 1.26, and 17.0 for Go 1.27. Go reads a
/// non-ASCII rune that is a letter, mark, number, punctuation or symbol in its
/// table. A rune every one of those releases reads is accepted. A rune only
/// the 17.0 table reads is `Unsupported`, because the answer depends on the
/// release. Any other rune is `Malformed`: no release reads it.
fn unlexable_rune(character: char) -> Option<BuildFileIssueKind> {
    use icu_properties::CodePointMapData;
    use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};

    static PRINTABLE_13: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S}&&\p{age:13.0}]$").expect("valid printable class")
    });
    // icu_properties 2.2.0 carries Unicode 17.0 data.
    const PRINTABLE_17: GeneralCategoryGroup = GeneralCategoryGroup::Letter
        .union(GeneralCategoryGroup::Mark)
        .union(GeneralCategoryGroup::Number)
        .union(GeneralCategoryGroup::Punctuation)
        .union(GeneralCategoryGroup::Symbol);
    if character.is_ascii() {
        return (!character.is_ascii_graphic()).then_some(BuildFileIssueKind::Malformed);
    }
    let mut buffer = [0; 4];
    if PRINTABLE_13.is_match(character.encode_utf8(&mut buffer)) {
        None
    } else if PRINTABLE_17.contains(CodePointMapData::<GeneralCategory>::new().get(character)) {
        Some(BuildFileIssueKind::Unsupported)
    } else {
        Some(BuildFileIssueKind::Malformed)
    }
}

// Quote decoding is shared by declaration and integrity grammars; comment
// recognition belongs only to the declaration lexer.
fn quoted_atom(
    contents: &str,
    offset: &mut usize,
    cancelled: &impl Fn() -> bool,
) -> Result<GoModToken, BuildFileIssue> {
    let start = *offset;
    // go.mod/go.work use interpreted quoted strings, not Go raw literals.
    if contents.as_bytes()[start] != b'"' {
        return Err(issue(BuildFileIssueKind::Malformed, start..start + 1));
    }

    let value = quoted_bytes(contents, offset, cancelled)?;
    String::from_utf8(value)
        .map(GoModToken::String)
        .map_err(|_| issue(BuildFileIssueKind::Unsupported, start..*offset))
}

/// Decode the value of one AST-selected Go string literal, not source syntax.
pub(crate) fn go_string_literal_bytes(literal: &str) -> Option<Vec<u8>> {
    let (value, rest) = go_string_literal_prefix(literal)?;
    rest.is_empty().then_some(value)
}

/// Decode a string at the start of an AST-selected literal or single-line
/// directive argument list. The caller supplies the line boundary for
/// interpreted strings. Go byte escapes need not produce valid UTF-8.
pub fn go_string_literal_prefix(literal: &str) -> Option<(Vec<u8>, &str)> {
    if !matches!(literal.as_bytes().first(), Some(b'"' | b'`')) {
        return None;
    }
    let mut offset = 0;
    let value = quoted_bytes(literal, &mut offset, &|| false).ok()?;
    Some((value, &literal[offset..]))
}

fn quoted_bytes(
    contents: &str,
    offset: &mut usize,
    cancelled: &impl Fn() -> bool,
) -> Result<Vec<u8>, BuildFileIssue> {
    let start = *offset;
    let delimiter = contents[*offset..].chars().next().expect("quote start");
    *offset += delimiter.len_utf8();
    let mut value = Vec::new();
    while *offset < contents.len() {
        if cancelled() {
            return Err(issue(BuildFileIssueKind::Cancelled, start..*offset));
        }
        let character = contents[*offset..].chars().next().expect("in-bounds UTF-8");
        *offset += character.len_utf8();
        if character == delimiter {
            return Ok(value);
        }
        if delimiter == '"' && character == '\\' {
            let Some(escaped) = contents[*offset..].chars().next() else {
                return Err(issue(BuildFileIssueKind::Malformed, start..*offset));
            };
            *offset += escaped.len_utf8();
            match escaped {
                '\\' | '"' => value.push(escaped as u8),
                'a' => value.push(7),
                'b' => value.push(8),
                'f' => value.push(12),
                'n' => value.push(b'\n'),
                'r' => value.push(b'\r'),
                't' => value.push(b'\t'),
                'v' => value.push(11),
                'x' | 'u' | 'U' | '0'..='7' => {
                    let (radix, digits, mut scalar) = match escaped {
                        'x' => (16, 2, 0),
                        'u' => (16, 4, 0),
                        'U' => (16, 8, 0),
                        _ => (8, 2, escaped.to_digit(8).unwrap()),
                    };
                    for _ in 0..digits {
                        if cancelled() {
                            return Err(issue(BuildFileIssueKind::Cancelled, start..*offset));
                        }
                        let digit = contents[*offset..]
                            .chars()
                            .next()
                            .and_then(|digit| digit.to_digit(radix))
                            .ok_or_else(|| issue(BuildFileIssueKind::Malformed, start..*offset))?;
                        *offset += 1; // radix digits are ASCII
                        scalar = scalar * radix + digit;
                    }
                    if matches!(escaped, 'u' | 'U') {
                        let rune = char::from_u32(scalar)
                            .ok_or_else(|| issue(BuildFileIssueKind::Malformed, start..*offset))?;
                        value.extend_from_slice(rune.encode_utf8(&mut [0; 4]).as_bytes());
                    } else {
                        let byte = u8::try_from(scalar)
                            .map_err(|_| issue(BuildFileIssueKind::Malformed, start..*offset))?;
                        value.push(byte);
                    }
                }
                _ => return Err(issue(BuildFileIssueKind::Malformed, start..*offset)),
            }
        } else if delimiter != '`' || character != '\r' {
            value.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
    Err(issue(BuildFileIssueKind::Malformed, start..*offset))
}

/// Parse module declarations. No directive establishes a selected version.
pub fn parse_go_mod(
    source: &str,
    limits: &BuildFileLimits,
    cancelled: impl Fn() -> bool,
) -> GoBuildDocument {
    // Go checks a retraction against the path of the `module` directive,
    // which may follow it.
    let retractions = RefCell::new(Vec::new());
    let (mut document, stopped) = parse_directives(
        source,
        limits,
        &cancelled,
        Grammar::Module,
        |keyword, args, indirect| go_mod_directive(&retractions, keyword, args, indirect),
    );
    let module_path = document
        .entries
        .iter()
        .find_map(|entry| match &entry.directive {
            GoDirective::Module(path) => Some(path.value.as_str()),
            _ => None,
        });
    let Some(module_path) = module_path else {
        // A parse that stopped early may not have reached the directive.
        if !stopped {
            document
                .issues
                .push(issue(BuildFileIssueKind::Malformed, 0..0));
        }
        return document;
    };
    for (range, versions) in retractions.into_inner() {
        if versions
            .iter()
            .any(|version| check_module_version(module_path, version).is_err())
        {
            document
                .issues
                .push(issue(BuildFileIssueKind::Malformed, range));
        }
    }
    document
}

/// Parse workspace membership and workspace replacement declarations.
pub fn parse_go_work(
    source: &str,
    limits: &BuildFileLimits,
    cancelled: impl Fn() -> bool,
) -> GoBuildDocument {
    parse_directives(
        source,
        limits,
        &cancelled,
        Grammar::Workspace,
        strict_directive,
    )
    .0
}

/// Every `replace` and `use` of a `go.mod` or `go.work`, or the issues that
/// may hide one.
///
/// Skip known non-path directives in either grammar without interpreting
/// their arguments. Future directives may name directories, so refuse them.
pub fn parse_go_local_paths(
    source: &str,
    limits: &BuildFileLimits,
    cancelled: impl Fn() -> bool,
) -> Result<Vec<GoDirectiveEntry>, Vec<BuildFileIssue>> {
    let (mut document, _) = parse_directives(
        source,
        limits,
        &cancelled,
        Grammar::Either,
        local_path_directive,
    );
    // A duplicate keeps its entry.
    document
        .issues
        .retain(|issue| issue.kind != BuildFileIssueKind::Duplicate);
    if document.issues.is_empty() {
        Ok(document.entries)
    } else {
        Err(document.issues)
    }
}

enum Grammar {
    Module,
    Workspace,
    Either,
}

impl Grammar {
    fn check_verb(&self, keyword: &str, block: bool) -> Result<(), BuildFileIssueKind> {
        match keyword {
            "go" | "toolchain" if block => Err(BuildFileIssueKind::Malformed),
            "go" | "toolchain" | "godebug" | "replace" => Ok(()),
            "use" if !matches!(self, Self::Module) => Ok(()),
            // `ignore` only removes directories from the go command's
            // wildcard package patterns such as `./...`. Bifrost gets those
            // package sets from `go list`, and an explicit import still loads
            // an ignored package. A consumer that expands a wildcard pattern
            // or proves vendored package contents statically must first
            // record and apply the ignored directories.
            "module" | "require" | "exclude" | "retract" | "tool" | "ignore"
                if !matches!(self, Self::Workspace) =>
            {
                Ok(())
            }
            _ => Err(BuildFileIssueKind::Unsupported),
        }
    }
}

/// The second value is true when lexing or a limit stopped the parse before the
/// whole file was read, so entries and issues describe only part of it.
fn parse_directives(
    source: &str,
    limits: &BuildFileLimits,
    cancelled: &impl Fn() -> bool,
    grammar: Grammar,
    // `Ok(None)` skips a line without an entry or an issue.
    decode: impl Fn(
        &str,
        &[SpannedToken],
        Option<Range<usize>>,
    ) -> Result<Option<GoDirective>, BuildFileIssueKind>,
) -> (GoBuildDocument, bool) {
    let mut document = GoBuildDocument {
        entries: Vec::new(),
        issues: Vec::new(),
    };
    let tokens = match lex(source, limits, cancelled) {
        Ok(tokens) => tokens,
        Err(error) => {
            document.issues.push(error);
            return (document, true);
        }
    };
    // Whether Go lexes a rune newer than Unicode 13.0 depends on the
    // toolchain, so the file is incomplete but its lines are still read.
    if let Some(token) = tokens.iter().find(|token| {
        bare(token).is_some_and(|text| {
            text.chars()
                .any(|character| unlexable_rune(character).is_some())
        })
    }) {
        document
            .issues
            .push(issue(BuildFileIssueKind::Unsupported, token.range.clone()));
    }
    let mut cursor = 0;
    let mut block: Option<(Option<&str>, Range<usize>)> = None;
    let mut seen = HashSet::new();
    let mut lines = 0;
    let mut stopped = false;
    while cursor < tokens.len() {
        if cancelled() {
            document.issues.push(issue(
                BuildFileIssueKind::Cancelled,
                tokens[cursor].range.clone(),
            ));
            stopped = true;
            break;
        }
        let start = cursor;
        while cursor < tokens.len() && !matches!(tokens[cursor].kind, GoModToken::Newline) {
            cursor += 1;
        }
        let line = &tokens[start..cursor];
        let comment = tokens.get(cursor).and_then(|token| token.comment.clone());
        cursor += usize::from(cursor < tokens.len());
        if line.is_empty() {
            continue;
        }
        if lines >= limits.max_entries {
            document
                .issues
                .push(issue(BuildFileIssueKind::EntryLimit, line[0].range.clone()));
            stopped = true;
            break;
        }
        lines += 1;
        let range = line[0].range.start
            ..comment
                .as_ref()
                .map_or(line.last().unwrap().range.end, |span| span.end);
        if matches!(line[0].kind, GoModToken::RightParen) {
            if line.len() != 1 || block.take().is_none() {
                document
                    .issues
                    .push(issue(BuildFileIssueKind::Malformed, range));
            }
            continue;
        }
        let (keyword, keyword_range, args) = if let Some((keyword, span)) = &block {
            let Some(keyword) = *keyword else { continue };
            (keyword, span.clone(), line)
        } else {
            let GoModToken::Identifier(keyword) = &line[0].kind else {
                document
                    .issues
                    .push(issue(BuildFileIssueKind::Malformed, range));
                continue;
            };
            let head = matches!(line.last().unwrap().kind, GoModToken::LeftParen);
            let empty = line.len() == 3
                && matches!(line[1].kind, GoModToken::LeftParen)
                && matches!(line[2].kind, GoModToken::RightParen);
            let check = if line.len() == 1 || (head && line.len() != 2) {
                Err(BuildFileIssueKind::Malformed)
            } else {
                grammar.check_verb(keyword, head || empty)
            };
            if let Err(kind) = check {
                document.issues.push(issue(kind, range));
                if head {
                    block = Some((None, line[0].range.clone()));
                }
                continue;
            }
            if head {
                block = Some((Some(keyword.as_str()), line[0].range.clone()));
                continue;
            }
            if empty {
                continue;
            }
            (keyword.as_str(), line[0].range.clone(), &line[1..])
        };
        let indirect = comment.filter(|span| {
            source[span.clone()]
                .strip_prefix("//")
                .is_some_and(|comment| comment.trim() == "indirect")
        });
        match decode(keyword, args, indirect) {
            Ok(None) => {}
            Ok(Some(directive)) => {
                let identity = match &directive {
                    GoDirective::Module(_) | GoDirective::Go(_) | GoDirective::Toolchain(_) => {
                        String::new()
                    }
                    GoDirective::Require { module, .. } => module.value.clone(),
                    GoDirective::Exclude { module, version } => {
                        format!("{}@{}", module.value, version.value)
                    }
                    GoDirective::Replace {
                        module, version, ..
                    } => format!(
                        "{}@{}",
                        module.value,
                        version.as_ref().map_or("", |v| &v.value)
                    ),
                    GoDirective::Use(path) => path.value.clone(),
                };
                if !seen.insert((keyword, identity)) {
                    document
                        .issues
                        .push(issue(BuildFileIssueKind::Duplicate, range.clone()));
                }
                document.entries.push(GoDirectiveEntry {
                    directive,
                    keyword_range,
                    range,
                });
            }
            Err(kind) => document.issues.push(issue(kind, range)),
        }
    }
    if let Some((_, span)) = block {
        document
            .issues
            .push(issue(BuildFileIssueKind::Malformed, span));
    }
    (document, stopped)
}

fn atom(token: &SpannedToken) -> Result<BuildFileAtom, BuildFileIssueKind> {
    let value = match &token.kind {
        GoModToken::Identifier(value) | GoModToken::String(value) => value,
        _ => return Err(BuildFileIssueKind::Malformed),
    };
    if value.is_empty()
        || value
            .chars()
            .any(|character| matches!(character, '\n' | '\r' | '\0'))
    {
        return Err(BuildFileIssueKind::Malformed);
    }
    Ok(BuildFileAtom {
        value: value.clone(),
        range: token.range.clone(),
    })
}

fn module_atom(token: &SpannedToken) -> Result<BuildFileAtom, BuildFileIssueKind> {
    // Go reads `replace[` as a `replace` of the module path `[`, which
    // ordinary module path validation does not describe.
    if punctuation(token) {
        return Err(BuildFileIssueKind::Unsupported);
    }
    let value = atom(token)?;
    if !valid_go_module_path(&value.value) {
        return Err(BuildFileIssueKind::Malformed);
    }
    Ok(value)
}

/// A one-character token that Go lexes on its own. A path or argument may
/// still be such a token, as in `use [`.
fn punctuation(token: &SpannedToken) -> bool {
    bare(token).is_some_and(|text| matches!(text, "[" | "]" | "{" | "}" | ","))
}

/// A string operand as Go's modfile `parseString` reads it: a bare token may
/// not contain a quote character, while a quoted token is already decoded.
fn string_operand(token: &SpannedToken) -> Result<BuildFileAtom, BuildFileIssueKind> {
    quote_free(token)?;
    atom(token)
}

fn quote_free(token: &SpannedToken) -> Result<(), BuildFileIssueKind> {
    if bare(token).is_some_and(|text| text.contains(['"', '\'', '`'])) {
        return Err(BuildFileIssueKind::Malformed);
    }
    Ok(())
}

fn bare(token: &SpannedToken) -> Option<&str> {
    match &token.kind {
        GoModToken::Identifier(value) => Some(value),
        _ => None,
    }
}

fn strict_directive(
    keyword: &str,
    args: &[SpannedToken],
    indirect: Option<Range<usize>>,
) -> Result<Option<GoDirective>, BuildFileIssueKind> {
    let directive = match (keyword, args) {
        ("godebug", [token])
            if bare(token).is_some_and(|text| {
                text.contains('=') && !text.contains(['"', '`', '\'', ','])
            }) =>
        {
            let text = bare(token).expect("guard matched a bare token");
            if !plain_name(text) {
                return Err(BuildFileIssueKind::Unsupported);
            }
            // cmd/go checks keys and other values against the running
            // toolchain at load; `default` must name a Go version.
            if let Some(version) = text.strip_prefix("default=")
                && version
                    .strip_prefix("go")
                    .and_then(crate::version::GoToolchainVersion::parse_release)
                    .is_none()
            {
                return Err(BuildFileIssueKind::Unsupported);
            }
            return Ok(None);
        }
        ("tool", [path]) => {
            // Go checks a tool with module.CheckImportPath. Module path rules
            // are stricter except for a leading dash, which Go also rejects,
            // so a path that fails either is Unsupported.
            let path = string_operand(path)?.value;
            if path.starts_with('-') || !valid_go_module_path(&path) {
                return Err(BuildFileIssueKind::Unsupported);
            }
            return Ok(None);
        }
        ("ignore", [path]) => {
            // Go reads the operand with parseString and does not interpret it
            // further, so any decoded quoted string is valid, including "" and
            // one with an escaped line break.
            quote_free(path)?;
            if !matches!(path.kind, GoModToken::String(_) | GoModToken::Identifier(_)) {
                return Err(BuildFileIssueKind::Malformed);
            }
            return Ok(None);
        }
        ("module", [path]) => Ok(GoDirective::Module(module_atom(path)?)),
        ("require", [path, version]) => {
            let (module, version) = module_version(path, version)?;
            Ok(GoDirective::Require {
                module,
                version,
                indirect,
            })
        }
        ("exclude", [path, version]) => {
            let (module, version) = module_version(path, version)?;
            Ok(GoDirective::Exclude { module, version })
        }
        ("replace" | "use", _) => return local_path_directive(keyword, args, indirect),
        ("go" | "toolchain", _) => toolchain_directive(keyword, args),
        _ => Err(BuildFileIssueKind::Malformed),
    };
    directive.map(Some)
}

fn local_path_directive(
    keyword: &str,
    args: &[SpannedToken],
    _indirect: Option<Range<usize>>,
) -> Result<Option<GoDirective>, BuildFileIssueKind> {
    match (keyword, args) {
        ("replace", _) => manifest_replacement(args).map(Some),
        ("use", [path]) => Ok(Some(GoDirective::Use(string_operand(path)?))),
        ("use", _) => Err(BuildFileIssueKind::Malformed),
        _ => Ok(None),
    }
}

/// A `go.mod` directive: the shared strict grammar, plus the checks only
/// `go.mod` has. Retraction endpoints cannot be checked until the `module`
/// directive is known, so they are collected.
fn go_mod_directive(
    retractions: &RefCell<Vec<(Range<usize>, Vec<String>)>>,
    keyword: &str,
    args: &[SpannedToken],
    indirect: Option<Range<usize>>,
) -> Result<Option<GoDirective>, BuildFileIssueKind> {
    if keyword == "retract" {
        let versions = retract_endpoints(args)?;
        let span = args
            .first()
            .expect("a retract with endpoints has operands")
            .range
            .start
            ..args
                .last()
                .expect("a retract with endpoints has operands")
                .range
                .end;
        retractions.borrow_mut().push((span, versions));
        return Ok(None);
    }
    let directive = strict_directive(keyword, args, indirect)?;
    // Cmd/go checks the replacement of the main module against its own path
    // major version. A workspace replacement is not checked.
    if let Some(GoDirective::Replace {
        source,
        source_version: Some(version),
        ..
    }) = &directive
    {
        check_module_version(&source.value, &version.value)?;
    }
    Ok(directive)
}

/// The endpoints of a `retract`. Loading the main module resolves any
/// noncanonical endpoint, such as `v1.2` or `v1.2.3+build`, through the module
/// proxy, so only a canonical endpoint depends on nothing outside this file.
/// In a gopkg.in module Go also rewrites a `-gopkgin-` version and queries the
/// rest.
fn retract_endpoints(args: &[SpannedToken]) -> Result<Vec<String>, BuildFileIssueKind> {
    let check = |token: &SpannedToken| {
        let version = string_operand(token)?.value;
        if is_canonical_go_module_version(&version) && !version.contains("-gopkgin-") {
            Ok(version)
        } else {
            Err(BuildFileIssueKind::Unsupported)
        }
    };
    match args {
        // Go reads an interval only when the first token is `[`.
        [left, low, comma, high, right]
            if bare(left) == Some("[") && bare(comma) == Some(",") && bare(right) == Some("]") =>
        {
            Ok(vec![check(low)?, check(high)?])
        }
        [version] if bare(version) != Some("[") => Ok(vec![check(version)?]),
        _ => Err(BuildFileIssueKind::Malformed),
    }
}

/// A module path and version whose major versions agree, as modfile requires
/// of `require` and `exclude`.
fn module_version(
    path: &SpannedToken,
    version: &SpannedToken,
) -> Result<(BuildFileAtom, BuildFileAtom), BuildFileIssueKind> {
    let module = module_atom(path)?;
    let version = version_atom(version)?;
    check_module_version(&module.value, &version.value)?;
    Ok((module, version))
}

/// Go's `module.SplitPathVersion`: the major-version suffix of a module path
/// (`/v2`, `.v2`, `.v2-unstable`), empty for none, or `None` when the last
/// element is an invalid major version such as `/v1`, `/v02` or `/v1.2`, or a
/// gopkg.in path has no `.vN`.
fn split_path_major(path: &str) -> Option<&str> {
    let bytes = path.as_bytes();
    if path.starts_with("gopkg.in/") {
        let mut end = bytes.len();
        if path.ends_with("-unstable") {
            end -= "-unstable".len();
        }
        let mut start = end;
        while start > 0 && bytes[start - 1].is_ascii_digit() {
            start -= 1;
        }
        if start <= 1 || bytes[start - 1] != b'v' || bytes[start - 2] != b'.' {
            return None;
        }
        let major = &path[start - 2..];
        return (major.len() > 2 && (bytes[start] != b'0' || major == ".v0")).then_some(major);
    }
    let mut start = bytes.len();
    let mut dot = false;
    while start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
        dot |= bytes[start - 1] == b'.';
        start -= 1;
    }
    if start <= 1 || start == bytes.len() || bytes[start - 1] != b'v' || bytes[start - 2] != b'/' {
        return Some("");
    }
    let major = &path[start - 2..];
    (!dot && major.len() > 2 && bytes[start] != b'0' && major != "/v1").then_some(major)
}

/// Go's `module.CheckPathMajor` for a canonical version.
fn path_major_matches(version: &str, path_major: &str) -> bool {
    let path_major = if path_major.starts_with(".v") {
        path_major.strip_suffix("-unstable").unwrap_or(path_major)
    } else {
        path_major
    };
    // An old bug generated v0.0.0 pseudo-versions for gopkg.in `.v1` paths.
    if version.starts_with("v0.0.0-") && path_major == ".v1" {
        return true;
    }
    let (major, _) = version
        .split_once('.')
        .expect("a canonical version has a minor number");
    match path_major.strip_prefix(['/', '.']) {
        None => {
            assert!(path_major.is_empty(), "path major {path_major:?}");
            major == "v0" || major == "v1" || version.ends_with("+incompatible")
        }
        Some(expected) => major == expected,
    }
}

/// Whether `path` is a module path Go accepts with `version`, for a version
/// that `is_canonical_go_module_version`.
fn check_module_version(path: &str, version: &str) -> Result<(), BuildFileIssueKind> {
    split_path_major(path)
        .filter(|path_major| path_major_matches(version, path_major))
        .map(|_| ())
        .ok_or(BuildFileIssueKind::Malformed)
}

/// A replacement in `go.mod` or `go.work`, which Go checks beyond the syntax
/// shared with `vendor/modules.txt`.
fn manifest_replacement(args: &[SpannedToken]) -> Result<GoDirective, BuildFileIssueKind> {
    let directive = replacement(args)?;
    let GoDirective::Replace {
        module,
        version,
        source,
        local,
        ..
    } = &directive
    else {
        unreachable!("replacement decoder returns only replacements");
    };
    match version {
        Some(version) => check_module_version(&module.value, &version.value)?,
        None => {
            split_path_major(&module.value).ok_or(BuildFileIssueKind::Malformed)?;
        }
    }
    // Go reads a directory with parseString. vendor/modules.txt writes one
    // with a bare quote, so `replacement` itself allows it.
    if *local {
        string_operand(args.last().expect("a replacement has a target"))?;
    }
    // Go refuses a backslash in a directory on a host whose separator is `/`.
    if *local && !cfg!(windows) && source.value.contains('\\') {
        return Err(BuildFileIssueKind::Malformed);
    }
    Ok(directive)
}

/// Go's `modfile.IsDirectoryPath`, which accepts every known Unix and Windows
/// path syntax because a go.mod can move between systems.
fn is_directory_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path == "."
        || path == ".."
        || ["./", ".\\", "../", "..\\", "/", "\\"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn toolchain_directive(
    keyword: &str,
    args: &[SpannedToken],
) -> Result<GoDirective, BuildFileIssueKind> {
    let [token] = args else {
        return Err(BuildFileIssueKind::Malformed);
    };
    let text = bare(token).ok_or(BuildFileIssueKind::Malformed)?;
    let value = atom(token)?;
    match keyword {
        "go" => {
            if !valid_go_release(&value.value) {
                return Err(BuildFileIssueKind::Malformed);
            }
            // No Go toolchain can load another major version.
            if value.value.split('.').next() != Some("1") {
                return Err(BuildFileIssueKind::Unsupported);
            }
            Ok(GoDirective::Go(value))
        }
        "toolchain" => {
            if !matches!(text, "default" | "go1") && !text.starts_with("go1.") {
                return Err(BuildFileIssueKind::Malformed);
            }
            if !plain_name(text) {
                return Err(BuildFileIssueKind::Unsupported);
            }
            Ok(GoDirective::Toolchain(value))
        }
        _ => unreachable!("only toolchain directives are passed"),
    }
}

/// A toolchain name or godebug setting Bifrost can admit: printable ASCII
/// without a path separator. This also refuses `/*`, which Go's lexer
/// rejects, and characters Go may not print.
fn plain_name(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'\\')
}

fn valid_go_release(value: &str) -> bool {
    // cmd/go GoVersionRE is lexical, with no upper bound on numbers.
    let base = value.trim_end_matches(|c: char| c.is_ascii_digit());
    let prefix = base.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let release = if prefix.len() == base.len() {
        value
    } else if base.len() == value.len() {
        return false;
    } else {
        prefix
    };
    let mut parts = release.split('.');
    parts
        .next()
        .is_some_and(|major| major != "0" && numeric(major))
        && parts.next().is_some_and(numeric)
        && parts.next().is_none_or(numeric)
        && parts.next().is_none()
}

/// Whether `version` is a canonical Go module version: `v<major>.<minor>.<patch>`
/// with numeric components without leading zeroes, an optional prerelease
/// (`-` followed by dot-separated nonempty alphanumeric or hyphen identifiers,
/// where all-numeric identifiers have no leading zeroes), and an optional
/// `+incompatible` build suffix only.
///
/// Validation is exact lexical syntax without semver coercion; pseudo-versions
/// and `+incompatible` remain exact values.
pub fn is_canonical_go_module_version(version: &str) -> bool {
    let Some(version) = version.strip_prefix('v') else {
        return false;
    };
    let (version, build) = version
        .split_once('+')
        .map_or((version, None), |(version, build)| (version, Some(build)));
    let (base, prerelease) = version
        .split_once('-')
        .map_or((version, None), |(base, pre)| (base, Some(pre)));
    let mut numbers = base.split('.');
    if !(numbers.next().is_some_and(numeric)
        && numbers.next().is_some_and(numeric)
        && numbers.next().is_some_and(numeric)
        && numbers.next().is_none())
        || build.is_some_and(|build| build != "incompatible")
        || prerelease.is_some_and(|pre| {
            pre.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    || (part.bytes().all(|byte| byte.is_ascii_digit()) && !numeric(part))
            })
        })
    {
        return false;
    }
    true
}

fn version_atom(token: &SpannedToken) -> Result<BuildFileAtom, BuildFileIssueKind> {
    let value = atom(token)?;
    if !is_canonical_go_module_version(&value.value) {
        return Err(BuildFileIssueKind::Malformed);
    }
    Ok(value)
}

fn replacement(args: &[SpannedToken]) -> Result<GoDirective, BuildFileIssueKind> {
    let Some(arrow) = args
        .iter()
        .position(|token| matches!(&token.kind, GoModToken::Identifier(value) if value == "=>"))
    else {
        return Err(BuildFileIssueKind::Malformed);
    };
    let (module, version) = match &args[..arrow] {
        [path] => (module_atom(path)?, None),
        [path, version] => (module_atom(path)?, Some(version_atom(version)?)),
        _ => return Err(BuildFileIssueKind::Malformed),
    };
    let (source, source_version, local) = match &args[arrow + 1..] {
        [path] => {
            let source = atom(path)?;
            let path = source.value.as_str();
            let local = is_directory_path(path);
            if !local {
                return Err(BuildFileIssueKind::Malformed);
            }
            (source, None, true)
        }
        [path, version] => (module_atom(path)?, Some(version_atom(version)?), false),
        _ => return Err(BuildFileIssueKind::Malformed),
    };
    Ok(GoDirective::Replace {
        module,
        version,
        source,
        source_version,
        local,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(source: &str) -> GoBuildDocument {
        parse_go_mod(source, &BuildFileLimits::default(), || false)
    }

    #[test]
    fn quoted_escapes_do_not_manufacture_module_identity() {
        for (source, kind) in [
            (
                "module \"example.com/lib\\q\"\n",
                BuildFileIssueKind::Malformed,
            ),
            (
                "module \"example.com/lib\\n\"\n",
                BuildFileIssueKind::Malformed,
            ),
            (
                "module \"example.com/lib\\xff\"\n",
                BuildFileIssueKind::Unsupported,
            ),
        ] {
            let document = module(source);
            assert!(!document.complete(), "{document:?}");
            assert_eq!(document.issues[0].kind, kind);
        }
        let escaped = module("module \"example.com/\\162\\x65\\u0070\\U0000006f\"\n");
        assert!(escaped.complete(), "{escaped:?}");
        assert!(
            matches!(&escaped.entries[0].directive, GoDirective::Module(path) if path.value == "example.com/repo")
        );
    }

    #[test]
    fn declarations_retain_versions_indirect_annotation_and_exact_source() {
        let source = "module example.com/app/v2\r\ngo 1.26\r\ntoolchain go1.26.1\r\nrequire (\r\n\t\"example.com/lib/v2\" v2.0.0-20260102030405-abcdef123456 // indirect\r\n)\r\nexclude example.com/lib/v2 v2.1.0\r\n";
        let document = module(source);
        assert!(document.complete(), "{:?}", document.issues);
        let entry = &document.entries[3];
        let GoDirective::Require {
            module,
            version,
            indirect,
        } = &entry.directive
        else {
            panic!("require");
        };
        assert_eq!(module.value, "example.com/lib/v2");
        assert_eq!(&source[module.range.clone()], "\"example.com/lib/v2\"");
        assert_eq!(version.value, "v2.0.0-20260102030405-abcdef123456");
        assert_eq!(&source[version.range.clone()], version.value);
        assert_eq!(&source[indirect.clone().unwrap()], "// indirect\r");
        assert_eq!(&source[entry.keyword_range.clone()], "require");
        assert!(matches!(
            document.entries[4].directive,
            GoDirective::Exclude { .. }
        ));
    }

    #[test]
    fn workspace_members_and_replacement_sources_retain_identity() {
        let source = "go 1.26\nuse (\n ./affected\n ./fixed\n ./missing\n)\nreplace (\n example.com/lib v1.2.0 => ../local\n example.com/other => example.com/fork/v2 v2.1.0\n)\n";
        let document = parse_go_work(source, &BuildFileLimits::default(), || false);
        assert!(document.complete(), "{:?}", document.issues);
        assert!(
            matches!(&document.entries[3].directive, GoDirective::Use(path) if path.value == "./missing")
        );
        assert!(matches!(&document.entries[4].directive,
            GoDirective::Replace { module, version: Some(version), source, source_version: None, local: true }
            if module.value == "example.com/lib" && version.value == "v1.2.0" && source.value == "../local"));
        assert!(matches!(&document.entries[5].directive,
            GoDirective::Replace { source, source_version: Some(version), local: false, .. }
            if source.value == "example.com/fork/v2" && version.value == "v2.1.0"));
    }

    #[test]
    fn malformed_and_unsupported_syntax_never_reports_complete() {
        for source in [
            "module example.com/app\nrequire example.com/lib\n",
            "module example.com/app\nrequire (\n example.com/lib v1.0.0\n",
            "module example.com/app\nreplace example.com/lib => example.com/fork\n",
            "module example.com/app\nreplace example.com/lib => ../local v1.0.0\n",
            "module example.com/app\nrequire example.com/lib v1.02.0\n",
            "module example.com/app\nrequire example.com/lib v1.0.0-01\n",
            "module example.com/app\nrequire example.com/lib \"v1.0.0\n",
            "module example.com/app\nunknown (\n)\n",
            "module example.com/app\n)\n",
        ] {
            let document = module(source);
            assert!(!document.complete(), "{source:?}");
            assert!(!document.issues.is_empty());
        }
    }

    #[test]
    fn conflicting_declarations_remain_visible_and_incomplete() {
        let document = module(
            "module example.com/app\nrequire example.com/lib v1.0.0\nrequire example.com/lib v1.1.0\nmodule example.com/other\n",
        );
        assert_eq!(document.entries.len(), 4);
        assert_eq!(
            document
                .issues
                .iter()
                .filter(|error| error.kind == BuildFileIssueKind::Duplicate)
                .count(),
            2
        );
        assert!(!document.complete());
    }

    #[test]
    fn multiple_modules_remain_separate_declaration_documents() {
        let affected = module("module example.com/affected\nrequire example.com/lib v1.2.0\n");
        let fixed = module("module example.com/fixed\nrequire example.com/lib v1.3.0\n");
        assert!(affected.complete() && fixed.complete());
        let GoDirective::Require { version: first, .. } = &affected.entries[1].directive else {
            panic!("require");
        };
        let GoDirective::Require {
            version: second, ..
        } = &fixed.entries[1].directive
        else {
            panic!("require");
        };
        assert_eq!(first.value, "v1.2.0");
        assert_eq!(second.value, "v1.3.0");
    }

    #[test]
    fn bounds_and_cancellation_are_explicit() {
        let source = "module example.com/app\nrequire example.com/lib v1.0.0\n";
        for (limits, expected) in [
            (
                BuildFileLimits {
                    max_bytes: 1,
                    ..Default::default()
                },
                BuildFileIssueKind::ByteLimit,
            ),
            (
                BuildFileLimits {
                    max_tokens: 1,
                    ..Default::default()
                },
                BuildFileIssueKind::TokenLimit,
            ),
            (
                BuildFileLimits {
                    max_entries: 1,
                    ..Default::default()
                },
                BuildFileIssueKind::EntryLimit,
            ),
        ] {
            let document = parse_go_mod(source, &limits, || false);
            assert!(!document.complete());
            assert_eq!(document.issues[0].kind, expected);
        }
        let document = parse_go_work(source, &BuildFileLimits::default(), || true);
        assert_eq!(document.issues[0].kind, BuildFileIssueKind::Cancelled);
    }
    #[test]
    fn build_document_inclusive_bounds() {
        let source = "module example.com/app";
        let limits = BuildFileLimits {
            max_bytes: source.len(),
            max_tokens: 2,
            ..Default::default()
        };
        let at = parse_go_mod(source, &limits, || false);
        assert!(at.complete(), "{at:?}");
        assert_eq!(at.entries.len(), 1);
        assert!(
            matches!(&at.entries[0].directive, GoDirective::Module(path) if path.value == "example.com/app" && path.range == (7..22))
        );
        let above = parse_go_mod(&format!("{source} "), &limits, || false);
        assert_eq!(above.issues[0], issue(BuildFileIssueKind::ByteLimit, 0..23));
        for suffix in ["\n", " // comment"] {
            let text = format!("{source}{suffix}");
            let limits = BuildFileLimits {
                max_tokens: 2,
                ..Default::default()
            };
            let above = parse_go_mod(&text, &limits, || false);
            assert!(!above.complete(), "{above:?}");
            let range = if suffix == "\n" {
                22..23
            } else {
                text.len()..text.len()
            };
            assert_eq!(
                above.issues[0],
                issue(BuildFileIssueKind::TokenLimit, range)
            );
        }
        let checksum = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let source: String = (0..1001)
            .map(|i| format!("example.com/lib{i} v1.0.0 {checksum}\n"))
            .collect();
        let result = parse_go_sum(&source, &BuildFileLimits::default(), || false);
        assert!(result.complete(), "{result:?}");
        assert_eq!(result.entries.len(), 1001);
        for (i, entry) in result.entries.iter().enumerate() {
            assert_eq!(entry.module.value, format!("example.com/lib{i}"));
            assert_eq!(entry.version.value, "v1.0.0");
            assert_eq!(entry.checksum.value, checksum);
            assert_eq!(&source[entry.module.range.clone()], entry.module.value);
        }
    }

    #[test]
    fn build_directive_grammar_oracle_table() {
        // Acceptance checked with Go's modfile parser (go mod edit -json).
        for (directive, complete) in [
            ("go 1.23", true),
            ("go 1.2x", false),
            ("toolchain go1.23.1", true),
            ("require example.com/lib v1.2.3", true),
            ("require example.com/lib v1x.2.3", false),
            ("exclude example.com/lib v1.02.3", false),
            ("replace example.com/lib => example.com/fork v1x.2.3", false),
            (
                "require example.com/lib v0.0.0-20260102030405-abcdef123456",
                true,
            ),
            ("replace example.com/lib => ./foo", true),
            ("replace example.com/lib => ../foo", true),
            ("replace example.com/lib => .", true),
            ("replace example.com/lib => ..", true),
            ("replace example.com/lib => /foo", true),
            ("replace example.com/lib => ..foo", false),
            // modfile.IsDirectoryPath: a drive letter and colon is a directory.
            ("replace example.com/lib => X:x", true),
            ("replace example.com/lib => X:", true),
            ("replace example.com/lib => c:/x", true),
            ("replace example.com/lib => x", false),
            ("replace example.com/lib => 1:x", false),
            // module.CheckPathMajor and module.SplitPathVersion, in every
            // directive that names a module and version.
            ("require example.com/m/v2 v2.0.0+incompatible", true),
            ("require example.com/m v2.0.0+incompatible", true),
            ("exclude example.com/m v1.2.3+incompatible", true),
            (
                "require example.com/m v0.0.0-20200101000000-abcdefabcdef",
                true,
            ),
            ("require gopkg.in/foo.v2 v2.1.0", true),
            ("require gopkg.in/foo.v0 v0.1.0", true),
            ("exclude gopkg.in/foo.v2-unstable v2.0.0", true),
            (
                "replace gopkg.in/foo.v1 v0.0.0-20200101000000-abcdefabcdef => ../x",
                true,
            ),
            ("replace example.com/m/v2 v2.0.0+incompatible => ../x", true),
            ("replace example.com/m/v2 => ../x", true),
            ("replace gopkg.in/foo.v2 => ../x", true),
            ("replace example.com/a => example.com/b/v2 v2.0.0", true),
            ("require example.com/m/v2 v1.2.3", false),
            ("exclude example.com/m/v2 v1.2.3", false),
            ("replace example.com/m/v2 v1.2.3 => ../x", false),
            ("require example.com/m v2.0.0", false),
            ("exclude example.com/m v2.0.0", false),
            ("replace example.com/m v2.0.0 => ../x", false),
            ("require gopkg.in/foo.v2 v1.0.0", false),
            ("require gopkg.in/foo.v2-unstable v1.0.0", false),
            ("require gopkg.in/foo v1.0.0", false),
            ("exclude gopkg.in/foo v1.0.0", false),
            ("require example.com/m/v1 v1.0.0", false),
            ("require example.com/m/v02 v2.0.0", false),
            ("require example.com/m/v2.1 v1.0.0", false),
            ("replace example.com/m/v1 v1.0.0 => ../x", false),
            ("replace example.com/m/v1 => ../x", false),
            ("replace example.com/m/v02 => ../x", false),
            ("replace gopkg.in/foo => ../x", false),
            // The replacement of the main module is checked against its path.
            ("replace example.com/a => example.com/b/v2 v1.0.0", false),
            ("replace example.com/a => example.com/b v2.0.0", false),
        ] {
            let source = format!("module example.com/app\n{directive}\n");
            let result = module(&source);
            assert_eq!(result.complete(), complete, "{source}: {result:?}");
            if complete {
                assert_eq!(result.entries.len(), 2);
                assert_eq!(
                    &source[result.entries[1].keyword_range.clone()],
                    directive.split_whitespace().next().unwrap()
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23472: a replace target with a backslash read as a complete local directory on Linux, where Go rejects it"
    )]
    fn go_mod_refuses_windows_directories_only_on_hosts_with_a_slash_separator() {
        // Go 1.26.11 rejects each of these on Linux in go.mod and go.work.
        // The vendor reader does not apply the host rule.
        for target in ["\\x", ".\\x", "C:\\x", "./a\\b", "\\\\srv\\x", "/a\\b"] {
            let line = format!("replace example.com/lib => {target}");
            let mod_source = format!("module example.com/app\n{line}\n");
            let work_source = format!("go 1.26\nuse .\n{line}\n");
            for (complete, kind) in [
                (module(&mod_source).complete(), "go.mod"),
                (
                    parse_go_work(&work_source, &BuildFileLimits::default(), || false).complete(),
                    "go.work",
                ),
                (
                    parse_go_local_paths(&mod_source, &BuildFileLimits::default(), || false)
                        .is_ok(),
                    "local paths",
                ),
            ] {
                assert_eq!(complete, cfg!(windows), "{kind}: {target}");
            }
            let vendor = format!("# example.com/lib v1.0.0 => {target}\n## explicit\n");
            let vendor = parse_vendor_modules(&vendor, &BuildFileLimits::default(), || false);
            assert!(vendor.complete(), "{target}: {vendor:?}");
            assert!(vendor.modules[0].replacement.as_ref().unwrap().local);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23102: require, exclude and retract read as complete with a version whose major did not match the module path"
    )]
    fn versions_match_the_major_version_of_their_module_path() {
        // Go 1.26.11 `go list -m all` rejects the false rows with a version
        // that should be another major. Go parses the file before it applies
        // the module directive, so a later `module` line counts for retract.
        for (source, complete) in [
            (
                "module example.com/a\nrequire example.com/m/v2 v1.2.3\n",
                false,
            ),
            (
                "module example.com/a\nexclude example.com/m v2.0.0\n",
                false,
            ),
            (
                "module example.com/a\nrequire example.com/m/v2 v2.0.0\n",
                true,
            ),
            ("module example.com/m/v2\nretract v1.2.3\n", false),
            ("module example.com/m/v2\nretract [v1.0.0, v1.2.0]\n", false),
            ("module example.com/m/v2\nretract [v2.0.0, v2.1.0]\n", true),
            (
                "module example.com/m/v2\nretract v2.0.0+incompatible\n",
                true,
            ),
            ("module example.com/m\nretract v2.0.0\n", false),
            ("module example.com/m\nretract v2.0.0+incompatible\n", true),
            ("module gopkg.in/foo.v2\nretract v1.0.0\n", false),
            ("retract v1.2.3\nmodule example.com/m/v2\n", false),
            ("retract v2.1.3\nmodule example.com/m/v2\n", true),
            (
                "module example.com/m/v2\nretract (\n v2.0.0\n v1.0.0\n)\n",
                false,
            ),
        ] {
            let document = module(source);
            assert_eq!(document.complete(), complete, "{source}: {document:?}");
            if !complete {
                assert_eq!(
                    document
                        .issues
                        .iter()
                        .map(|issue| issue.kind)
                        .collect::<Vec<_>>(),
                    [BuildFileIssueKind::Malformed],
                    "{source}"
                );
            }
        }
    }

    #[test]
    fn lexer_runes_follow_the_unicode_13_and_17_printable_tables() {
        // Go's isIdent is !unicode.IsSpace(r) && unicode.IsPrint(r). Outside
        // Go's own delimiters, Go 1.20.14 reads exactly the 143,672 accepted
        // runes and Go 1.27.5 exactly those plus the 15,933 Unsupported ones
        // (each compared rune by rune with a Go program). Go 1.26.11 reads
        // 148,990, all within the Go 1.27.5 set.
        let delimiters = [' ', '(', ')', '[', ']', '{', '}', ','];
        let count = |expected: Option<BuildFileIssueKind>| {
            (0..=0x10FFFF)
                .filter_map(char::from_u32)
                .filter(|character| !delimiters.contains(character))
                .filter(|character| unlexable_rune(*character) == expected)
                .count()
        };
        assert_eq!(count(None), 143_672);
        assert_eq!(count(Some(BuildFileIssueKind::Unsupported)), 15_933);
        for (character, expected) in [
            ('a', None),
            ('~', None),
            ('\u{e9}', None),
            ('\u{fffd}', None),
            ('\u{4e2d}', None),
            ('\u{7f}', Some(BuildFileIssueKind::Malformed)),
            ('\u{a0}', Some(BuildFileIssueKind::Malformed)),
            ('\u{200b}', Some(BuildFileIssueKind::Malformed)),
            ('\u{feff}', Some(BuildFileIssueKind::Malformed)),
            ('\u{1fae0}', Some(BuildFileIssueKind::Unsupported)),
            ('\u{1fae8}', Some(BuildFileIssueKind::Unsupported)),
            // Unicode 15.1, 16.0 and 17.0 additions that Go 1.27 reads.
            ('\u{2ffc}', Some(BuildFileIssueKind::Unsupported)),
            ('\u{10d40}', Some(BuildFileIssueKind::Unsupported)),
            ('\u{1faea}', Some(BuildFileIssueKind::Unsupported)),
            ('\u{323b0}', Some(BuildFileIssueKind::Unsupported)),
            // Unassigned in 17.0, or a format character, in every release.
            ('\u{378}', Some(BuildFileIssueKind::Malformed)),
            ('\u{1343f}', Some(BuildFileIssueKind::Malformed)),
            ('\u{3347a}', Some(BuildFileIssueKind::Malformed)),
        ] {
            assert_eq!(unlexable_rune(character), expected, "{character:?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23113: the strict readers accepted tokens Go's lexer rejects, so a go.mod Go refuses read as complete"
    )]
    fn go_lexer_failures_refuse_the_whole_file() {
        // Go 1.26.11 rejects each of these files with a parse error.
        for source in [
            "\u{feff}module example.com/app\n",
            "module example.com/app\nuse /*\n",
            "module example.com/app\nrequire example.com/lib/* v1.0.0\n",
            "module example.com/app\nrequire example.com/lib\u{0}x v1.0.0\n",
            "module example.com/app\nreplace example.com/a => \"./a\nb\"\n",
            "module example.com/app\nreplace example.com/a => ./a\u{200b}b\n",
        ] {
            let document = module(source);
            assert!(document.entries.is_empty(), "{source:?}: {document:?}");
            assert_eq!(
                document
                    .issues
                    .iter()
                    .map(|issue| issue.kind)
                    .collect::<Vec<_>>(),
                [BuildFileIssueKind::Malformed],
                "{source:?}"
            );
        }
        // A bad rune in a line the local-path reader skips still refuses.
        let read = |source: &str| {
            parse_go_local_paths(source, &BuildFileLimits::default(), || false).is_ok()
        };
        assert!(!read(
            "module example.com/app\nrequire example.com/lib v1.0.0 // \u{200b}\nrequire example.com/lib\u{200b} v1.0.0\n"
        ));
        assert!(read(
            "module example.com/app\nrequire example.com/lib v1.0.0 // \u{200b} /*\nuse ./a\n"
        ));
        // Go accepts non-ASCII paths, and a quote only in a quoted operand.
        let work =
            |source: &str| parse_go_work(source, &BuildFileLimits::default(), || false).complete();
        assert!(work("go 1.26\nuse ./caf\u{e9}\nuse ./\u{4e2d}\u{6587}\n"));
        // Go 1.20 rejects a rune from Unicode 14.0 that later Go accepts: the
        // file is Unsupported, but the module identity reader keeps its path.
        let newer = "module example.com/app\ngo 1.26\nignore ./\u{1fae0}\n";
        assert_eq!(
            module(newer)
                .issues
                .iter()
                .map(|issue| issue.kind)
                .collect::<Vec<_>>(),
            [BuildFileIssueKind::Unsupported]
        );
        assert_eq!(
            crate::packages::go_module_path_from_source(newer).as_deref(),
            Some("example.com/app")
        );
        // A rune no Go release reads refuses the whole file and its identity.
        for rune in ['\u{378}', '\u{1343f}'] {
            let source = format!("module example.com/app\ngo 1.26\nignore ./{rune}\n");
            assert_eq!(
                module(&source)
                    .issues
                    .iter()
                    .map(|issue| issue.kind)
                    .collect::<Vec<_>>(),
                [BuildFileIssueKind::Malformed],
                "{rune:?}"
            );
            assert_eq!(crate::packages::go_module_path_from_source(&source), None);
        }
        // A Unicode 17.0 rune that Go 1.27 reads keeps the identity.
        let newest = "module example.com/app\ngo 1.27\nignore ./\u{323b0}\n";
        assert_eq!(
            crate::packages::go_module_path_from_source(newest).as_deref(),
            Some("example.com/app")
        );
        assert!(work("go 1.26\nuse \"./a\\\"b\"\n"));
        assert!(!work("go 1.26\nuse ./a\"b\n"));
        assert!(!work("go 1.26\nuse ./a'b\n"));
        assert!(!work("go 1.26\nreplace example.com/a => ./a`b\n"));
        assert!(work("go 1.26\nreplace example.com/a => \"./a'b\"\n"));
        // vendor/modules.txt writes a local path with a quote bare.
        let vendor = parse_vendor_modules(
            "# example.com/a v1.0.0 => ./O'Brien\n## explicit\n",
            &BuildFileLimits::default(),
            || false,
        );
        assert!(vendor.complete(), "{vendor:?}");
        assert_eq!(
            vendor.modules[0].replacement.as_ref().unwrap().source.value,
            "./O'Brien"
        );
    }

    #[test]
    fn go_literal_escape_values_match_specification() {
        // Go specification string-literal table, also checked by strconv.Unquote.
        // The raw decoder remains usable for AST-selected tags, while modfile
        // quoted atoms admit interpreted strings only.
        for (literal, expected) in [
            (
                r#""\a\b\f\n\r\t\v\\\"""#,
                b"\x07\x08\x0c\n\r\t\x0b\\\"".as_slice(),
            ),
            (r#""\101\x42\u0043\U00000044""#, b"ABCD".as_slice()),
            ("`raw\r\nvalue`", b"raw\nvalue".as_slice()),
        ] {
            assert_eq!(
                go_string_literal_bytes(literal).as_deref(),
                Some(expected),
                "{literal}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a23aa6f37f80: quicksilver round 11 on brokk-bifrost-go: go.mod accepted raw quoted strings"
    )]
    fn build_files_reject_raw_quotes() {
        for source in [
            "module `example.com/app`",
            "module example.com/app\nreplace example.com/lib => `../foo`",
        ] {
            let result = module(source);
            assert!(!result.complete(), "{result:?}");
            assert!(
                result
                    .issues
                    .iter()
                    .any(|i| i.kind == BuildFileIssueKind::Malformed)
            );
        }
        let result = parse_go_work("use `./foo`", &BuildFileLimits::default(), || false);
        assert!(!result.complete(), "{result:?}");
    }

    #[test]
    fn bare_zero_arg_directive_is_malformed_while_unsupported_directives_stay_unsupported() {
        let bare = module("module example.com/app\ninvalid_directive\n");
        assert_eq!(
            bare.issues.iter().map(|i| i.kind).collect::<Vec<_>>(),
            vec![BuildFileIssueKind::Malformed]
        );

        let unknown = module("module example.com/app\nunknown v1.0.0\n");
        assert_eq!(
            unknown.issues.iter().map(|i| i.kind).collect::<Vec<_>>(),
            vec![BuildFileIssueKind::Unsupported]
        );

        let unknown_block = module("module example.com/app\nunknown (\n)\n");
        assert_eq!(
            unknown_block
                .issues
                .iter()
                .map(|i| i.kind)
                .collect::<Vec<_>>(),
            vec![BuildFileIssueKind::Unsupported]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14588: go.mod could name an outside directory as `replace[ => /dir`, and a custom toolchain name hid the local paths"
    )]
    fn local_paths_are_all_read_or_the_file_is_refused() {
        // Accepted and rejected by the go command 1.26.11 as noted.
        let read = |source: &str| {
            parse_go_local_paths(source, &BuildFileLimits::default(), || false).map(|entries| {
                entries
                    .into_iter()
                    .map(|entry| match entry.directive {
                        GoDirective::Replace { source, .. } => source.value,
                        GoDirective::Use(member) => member.value,
                        other => panic!("not a local path: {other:?}"),
                    })
                    .collect::<Vec<_>>()
            })
        };
        // Go accepts all of these directives.
        let others = "module example.com/app\ngo 1.24alpha1\ntoolchain go1.24.0-custom\n\
            godebug default=go1.21\ntool example.com/app/cmd\nignore ./x\n\
            retract (\n\t[v1.0.0, v1.1.0] // why\n\tv1.2.0\n)\nrequire ()\nreplace ()\n";
        assert_eq!(read(others), Ok(Vec::new()));
        assert_eq!(
            read(&format!(
                "{others}replace (\n\texample.com/a => /a\n\texample.com/a => /b\n)\nuse /c\n"
            )),
            Ok(vec!["/a".into(), "/b".into(), "/c".into()])
        );
        // Go accepts a drive letter and colon as a directory, and a module
        // replacement with a version of another major in go.work.
        assert_eq!(
            read("replace (\n\texample.com/a => X:x\n\texample.com/b => X:\n)\n"),
            Ok(vec!["X:x".into(), "X:".into()])
        );
        assert_eq!(
            read("replace example.com/a => example.com/b/v2 v1.0.0\n"),
            Ok(vec!["example.com/b/v2".into()])
        );
        for hidden in [
            // Go rejects an old module path with an invalid or mismatched
            // major version even without a replacement directory version.
            "replace example.com/m/v2 v1.0.0 => /dir\n",
            "replace example.com/m/v1 => /dir\n",
            "replace gopkg.in/foo => /dir\n",
            // Go accepts these two and reads `/dir`.
            "require[ v1.0.0\nreplace[ => /dir\n",
            "replace(\n[ => /dir\n)\n",
            // Go resolves the version `v0`, which Bifrost does not.
            "replace example.com/a v0 => /dir\n",
            "replace (\n\texample.com/a v0 => /dir\n)\n",
            // Go rejects the rest.
            "retract (\n\tv1.0.0\n",
            "retract (\n\tv1.0.0\n) replace example.com/a => /dir\n",
            "retract v1.0.0 (\nreplace example.com/a => /dir\n)\n",
            "use\n",
            "unknown /dir\n",
            "ignore \"\\q\"\nreplace example.com/a => /dir\n",
            "ignore \"\\xff\"\nreplace example.com/a => /dir\n",
        ] {
            assert!(read(&format!("{others}{hidden}")).is_err(), "{hidden}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22918: valid workspace directives prevented Go discovery"
    )]
    fn workspace_directives_keep_use_members() {
        // Go 1.26.11 accepts these forms and rejects the second group.
        let accepted = [
            "godebug default=go1.24preview",
            "godebug default=go1.21",
            "godebug (\ndefault=go1.21\n)",
            "toolchain default",
            "toolchain go1.24.0-custom",
            "toolchain go1",
            "toolchain go1.foo",
            "toolchain go1.24rc1",
            "go 1.24alpha1",
            "go 1.24rc1",
            "go 1.23.0",
            "replace ()",
            "use [",
        ];
        let rejected = [
            "go (\n1.23\n)",
            "toolchain (\ngo1.23\n)",
            "toolchain local",
            "toolchain go2.0",
            "godebug \"default=go1.21\"",
            "godebug default",
            "go \"1.23\"",
            "tool example.com/a",
            "ignore ./x",
            "unknown ./x",
        ];
        for (cases, valid) in [(&accepted[..], true), (&rejected[..], false)] {
            for case in cases {
                let prefix = if case.starts_with("go ") {
                    ""
                } else {
                    "go 1.23\n"
                };
                let source = format!("{prefix}{case}\nuse ./a\n");
                let doc = parse_go_work(&source, &BuildFileLimits::default(), || false);
                assert_eq!(doc.complete(), valid, "{case}: {doc:?}");
                let result = crate::package_discovery::go_discovery_domains(
                    &std::env::temp_dir(),
                    &[
                        ("go.work".into(), source),
                        ("a/go.mod".into(), "module example.com/a\n".into()),
                    ],
                );
                if valid {
                    let domains = result.unwrap();
                    assert_eq!(domains.len(), 1);
                    assert_eq!(domains[0].gowork_path, "go.work");
                    assert_eq!(domains[0].modules, [("a".into(), "example.com/a".into())]);
                } else {
                    assert!(result.is_err(), "{case}");
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22918: valid Go module syntax discarded dependency evidence"
    )]
    fn module_metadata_and_version_ordering() {
        // Go 1.26.11 accepts these directives.
        let parse = |line: &str| module(&format!("module example.com/a\n{line}\n"));
        for line in [
            "tool example.com/a/cmd",
            "tool (\nexample.com/a/cmd\n)",
            "godebug default=go1.21",
            "retract v1.0.0",
            "retract [v1.0.0, v1.1.0] // reason",
            "retract[v1.0.0,v1.1.0]",
            "retract \"v1.2.3\"",
            "tool \"example.com/a/cmd\"",
            "require ()",
            "go 1.24alpha1",
            "ignore ./x",
            "ignore ()",
            "ignore (\n./x\nx\n)",
            "ignore ./x // reason\nignore ./x",
            "ignore /x",
            "ignore ../x",
            "ignore [",
            "ignore \"./x/*\"",
            "ignore \"\"",
            // Non-ASCII letters, a comment marker inside a token or string, a
            // quote inside a quoted string and an escaped line break.
            "ignore ./\u{e9}",
            "ignore ./\u{4e2d}\u{6587}",
            "ignore ./\u{fffd}",
            "ignore a//*b",
            "ignore \"a/*b\"",
            "ignore ./x // /*",
            "ignore \"./a\\\"b\"",
            "ignore \"a\\nb\"",
            "// /* */\nignore ./x",
            "ignore \"a'b\" // it's `quoted`",
        ] {
            assert!(parse(line).complete(), "{line}");
        }
        for line in [
            "retract [",
            "retract [v1.0.0, 'v1.2']",
            "tool 'example.com/a/cmd'",
            "tool example.com/a/`cmd",
            "ignore",
            "ignore ./a ./b",
            "ignore ./a,b",
            "ignore (\n./a ./b\n)",
            "ignore a'b",
            "ignore `./x`",
            "ignore \"./x\\q\"",
        ] {
            assert!(!parse(line).complete(), "{line}");
        }
        // Go resolves a noncanonical retraction through the module proxy and
        // rejects an invalid tool import path. Bifrost refuses a toolchain or
        // godebug text with a path separator, which Go accepts.
        for line in [
            "tool example.com/a@b",
            "tool -example.com/cmd",
            "tool example.com/~1",
            "retract v1.2",
            "retract v1.2.3+build.1",
            "retract v1.2.3-gopkgin-main",
            "toolchain go1.24.0/custom",
            "godebug default=gogo1.21",
            "godebug default=go1.21-custom",
            "godebug default=bogus",
            "godebug default=go1.x",
            "go 2.0",
        ] {
            let kinds: Vec<_> = parse(line).issues.iter().map(|issue| issue.kind).collect();
            assert_eq!(kinds, [BuildFileIssueKind::Unsupported], "{line}");
        }
        // Go's lexer rejects these anywhere in the file, so nothing is read
        // and no missing `module` is added. Go reads an identifier rune only
        // if it is printable and not a space: a `/*` that is not inside a
        // comment or string, a raw line break in a string, an ASCII control or
        // DEL, and a non-ASCII rune that is not a letter, mark, number,
        // punctuation or symbol (no-break space, zero width space).
        for line in [
            "ignore ./x/*",
            "ignore /*x",
            "ignore a/*b*/",
            "ignore \"a\nb\"",
            "toolchain go1.24.0/*custom*/",
            "toolchain go1.24\u{200b}",
            "godebug a=/*x*/",
            "godebug a=\u{7f}",
            "ignore ./a\u{0}b",
            "ignore ./a\u{c}b",
            "ignore ./a\u{b}b",
            "ignore ./a\u{85}b",
            "ignore ./a\u{a0}b",
            "ignore ./a\u{3000}b",
            "ignore ./a\u{feff}b",
            "ignore ./a\u{e000}b",
            "ignore (\n./x\n/*\n)",
        ] {
            let kinds: Vec<_> = parse(line).issues.iter().map(|issue| issue.kind).collect();
            assert_eq!(kinds, [BuildFileIssueKind::Malformed], "{line:?}");
            assert!(parse(line).entries.is_empty(), "{line:?}");
        }
        // Printable in Unicode 15.0, which Go 1.26 reads, but not assigned in
        // Unicode 13.0, which Go 1.20 uses: the toolchain decides.
        for line in ["ignore ./\u{1fae0}", "ignore ./\u{1fae8}"] {
            let kinds: Vec<_> = parse(line).issues.iter().map(|issue| issue.kind).collect();
            assert_eq!(kinds, [BuildFileIssueKind::Unsupported], "{line}");
        }
        assert!(parse("go 1.24alpha1").go_language_version().is_some());
        let patch_rc = parse("go 1.23.0rc1");
        assert!(patch_rc.complete());
        assert!(patch_rc.go_language_version().is_none());
    }
}
