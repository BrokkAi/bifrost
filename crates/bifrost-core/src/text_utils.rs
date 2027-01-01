use crate::analyzer::Language;

/// Normalize identifiers without allocating when they are already NFKC.
pub fn nfkc_normalize(value: &str) -> std::borrow::Cow<'_, str> {
    use unicode_normalization::UnicodeNormalization;
    if value.is_ascii() || unicode_normalization::is_nfkc(value) {
        std::borrow::Cow::Borrowed(value)
    } else {
        std::borrow::Cow::Owned(value.nfkc().collect())
    }
}

pub(crate) fn line_start_offsets(content: &str) -> impl Iterator<Item = usize> + '_ {
    let mut iter = content.char_indices().peekable();
    std::iter::once(0).chain(std::iter::from_fn(move || {
        loop {
            let (index, ch) = iter.next()?;
            let next_start = match ch {
                '\r' => {
                    if let Some((next_index, '\n')) = iter.peek().copied() {
                        iter.next();
                        next_index + '\n'.len_utf8()
                    } else {
                        index + ch.len_utf8()
                    }
                }
                '\n' => index + ch.len_utf8(),
                _ => continue,
            };
            return Some(next_start);
        }
    }))
}

pub fn compute_line_starts(content: &str) -> Vec<usize> {
    line_start_offsets(content).collect()
}

/// Find a line without allocating an index, using the same mixed-line-ending
/// rules as `compute_line_starts`.
pub fn line_index_for_content_offset(content: &str, offset: usize) -> usize {
    line_start_offsets(content)
        .take_while(|start| *start <= offset)
        .count()
        .saturating_sub(1)
}

/// Refuse an index whose slots exceed the allowance before allocating them.
/// Counting and filling use the same canonical mixed-line-ending iterator.
pub fn compute_line_starts_bounded(content: &str, max_bytes: usize) -> Option<Vec<usize>> {
    let count = line_start_offsets(content).count();
    let bytes = count.checked_mul(std::mem::size_of::<usize>())?;
    if bytes > max_bytes {
        return None;
    }
    let mut starts = Vec::with_capacity(count);
    if starts
        .capacity()
        .checked_mul(std::mem::size_of::<usize>())?
        > max_bytes
    {
        return None;
    }
    starts.extend(line_start_offsets(content));
    debug_assert_eq!(starts.len(), count);
    Some(starts)
}

pub fn find_line_index_for_offset(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(index) => index,
        Err(index) => index.saturating_sub(1),
    }
}

/// Convert a byte offset to the analyzer's 1-based line and character-column
/// convention using canonical mixed-line-ending boundaries.
pub fn line_column_for_offset(
    content: &str,
    line_starts: &[usize],
    offset: usize,
) -> (usize, usize) {
    LineColumnCursor::new(content, line_starts).position(offset)
}

/// Convert nondecreasing byte offsets without recounting a line's prefix.
/// Each affected line is traversed only up to its last requested character.
/// Like `line_column_for_offset`, offsets clamp to EOF and snap to UTF-8
/// boundaries. The source and its canonical line index are borrowed.
pub struct LineColumnCursor<'a> {
    content: &'a str,
    line_starts: &'a [usize],
    boundary: usize,
    line_index: usize,
    column: usize,
    #[cfg(test)]
    inspected_bytes: usize,
}

impl<'a> LineColumnCursor<'a> {
    pub fn new(content: &'a str, line_starts: &'a [usize]) -> Self {
        Self {
            content,
            line_starts,
            boundary: 0,
            line_index: 0,
            column: 1,
            #[cfg(test)]
            inspected_bytes: 0,
        }
    }

    pub fn position(&mut self, offset: usize) -> (usize, usize) {
        let mut boundary = offset.min(self.content.len());
        while boundary > 0 && !self.content.is_char_boundary(boundary) {
            boundary -= 1;
        }
        debug_assert!(
            boundary >= self.boundary,
            "column cursor offsets must be ordered"
        );
        let line_index = find_line_index_for_offset(self.line_starts, boundary);
        if line_index != self.line_index {
            self.boundary = self.line_starts.get(line_index).copied().unwrap_or(0);
            self.column = 1;
            self.line_index = line_index;
        }
        self.column = self.content.get(self.boundary..boundary).map_or(1, |part| {
            #[cfg(test)]
            {
                self.inspected_bytes += part.len();
            }
            self.column + part.chars().count()
        });
        self.boundary = boundary;
        (line_index + 1, self.column)
    }
}

/// Whether a C++ identifier has a valid start and continuation characters.
pub fn is_cpp_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || unicode_ident::is_xid_start(c))
        && chars.all(|c| is_identifier_char(c, Language::Cpp))
}

/// Language-independent identifier continuation, for contexts without a language.
pub fn is_unicode_identifier_char(c: char) -> bool {
    c == '_' || unicode_ident::is_xid_continue(c)
}

/// A Unicode letter (general category Lu, Ll, Lt, Lm or Lo), as Go's
/// `unicode.IsLetter` defines one.
pub fn is_unicode_letter(c: char) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};
    matches!(
        get_general_category(c),
        G::UppercaseLetter
            | G::LowercaseLetter
            | G::TitlecaseLetter
            | G::ModifierLetter
            | G::OtherLetter
    )
}

/// A Unicode decimal digit (general category Nd), as Go's `unicode.IsDigit`
/// defines one.
pub fn is_unicode_decimal_digit(c: char) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};
    get_general_category(c) == G::DecimalNumber
}

/// Whether `name` is a bare identifier spelling suitable for rename.
///
/// A name is accepted only when it is a valid identifier in the language
/// specification, tokenizes as one identifier in the bundled grammar, is
/// selected whole by [`is_identifier_char`] (so a renamed symbol can be
/// selected again), and is free of identifier-equivalence hazards. That last
/// rule is uniform across languages rather than per-language: no format or
/// control character (Cf, Cc: join controls ZWNJ/ZWJ and Java/C# identifier
/// ignorables, which some languages drop when comparing identifiers and rustc
/// forbids) and NFC in every language (NFKC for Python), so a renamed spelling
/// can never equal a different existing name after a compiler's
/// normalization. This refuses a few rare valid spellings (JavaScript names
/// with ZWNJ/ZWJ, non-NFC Java or Go names); refusing is fail-closed. Sigils
/// and escaped spellings require target-aware edits and are refused.
pub fn is_bare_identifier(name: &str, language: Language) -> bool {
    use unicode_general_category::{GeneralCategory as G, get_general_category};

    let normalized = match language {
        Language::Python => unicode_normalization::is_nfkc(name),
        _ => unicode_normalization::is_nfc(name),
    };
    if !normalized {
        return false;
    }
    let classify = |c: char| {
        let category = get_general_category(c);
        let letter = is_unicode_letter(c);
        let number_letter = category == G::LetterNumber;
        let digit = is_unicode_decimal_digit(c);
        let mark = matches!(category, G::NonspacingMark | G::SpacingMark);
        let connector = category == G::ConnectorPunctuation;
        let underscore = c == '_';
        match language {
            // Go specification: Source code representation and Identifiers.
            // https://go.dev/ref/spec#Identifiers
            // tree-sitter-go 0.25.0 grammar.js:860 uses XID.
            Language::Go => (
                (letter || underscore) && (underscore || unicode_ident::is_xid_start(c)),
                (letter || underscore || digit) && unicode_ident::is_xid_continue(c),
            ),
            // JLS 3.8 and Character.isJavaIdentifierStart/Part.
            // https://docs.oracle.com/javase/specs/jls/se21/html/jls-3.html#jls-3.8
            Language::Java => {
                let start = letter || number_letter || connector || category == G::CurrencySymbol;
                // tree-sitter-java 0.23.5 grammar.js:1290 uses XID plus `$`
                // (and U+00A2 in continuation).
                (
                    start && (underscore || c == '$' || unicode_ident::is_xid_start(c)),
                    (start || digit || mark)
                        && (c == '$' || c == '\u{a2}' || unicode_ident::is_xid_continue(c)),
                )
            }
            // C# specification 6.4.3, Identifiers.
            // https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/language-specification/lexical-structure#643-identifiers
            Language::CSharp => {
                let start = letter || number_letter || underscore;
                // brokk-tree-sitter-c-sharp 0.23.9 grammar.js:2186 uses XID.
                (
                    start && (underscore || unicode_ident::is_xid_start(c)),
                    (start || digit || mark || connector) && unicode_ident::is_xid_continue(c),
                )
            }
            // Kotlin specification, syntax and grammar: Identifier.
            // https://kotlinlang.org/spec/syntax-and-grammar.html#identifiers
            // Scala 2.13 specification 1.1: Identifiers. Exclude `$`: the
            // existing rename path does not establish that it is safe.
            // https://www.scala-lang.org/files/archive/spec/2.13/01-lexical-syntax.html#identifiers
            // Kotlin grammar.js:1682 restricts start to L or `_`.
            Language::Kotlin => {
                let start = letter || underscore;
                (start, start || digit)
            }
            // Scala grammar.js:2683 admits ASCII digits only.
            Language::Scala => {
                let start = letter || number_letter || underscore;
                (start, start || c.is_ascii_digit())
            }
            // ECMAScript 12.7 Identifier Names and Unicode 16 PropList.txt.
            // https://tc39.es/ecma262/#sec-names-and-keywords
            // brokk-tree-sitter-javascript 0.25.3 grammar.js:1190 and the
            // TypeScript grammar's identifier token admit these characters.
            // U+2E2F is the only Pattern_Syntax member in these categories;
            // Pattern_White_Space has no members in them.
            Language::JavaScript | Language::TypeScript => {
                let other_start = matches!(c, '\u{1885}'..='\u{1886}' | '\u{2118}' | '\u{212e}' | '\u{309b}'..='\u{309c}');
                let other_continue = matches!(c, '\u{b7}' | '\u{387}' | '\u{1369}'..='\u{1371}' | '\u{19da}' | '\u{200c}'..='\u{200d}' | '\u{30fb}' | '\u{ff65}');
                let start = ((letter || number_letter) && c != '\u{2e2f}')
                    || other_start
                    || underscore
                    || c == '$';
                (start, start || digit || mark || connector || other_continue)
            }
            // PEP 3131; Rust Reference: Identifiers; C++23 [lex.name].
            // https://peps.python.org/pep-3131/
            // https://doc.rust-lang.org/reference/identifiers.html
            // https://eel.is/c++draft/lex.name
            // tree-sitter-python 0.25.0 grammar.js:1165, brokk-tree-sitter-rust
            // 0.24.9 grammar.js:1771 and brokk-tree-sitter-cpp 0.24.8
            // src/grammar.json use XID. None is the language-neutral fallback.
            Language::Python | Language::Rust | Language::Cpp | Language::None => (
                underscore || unicode_ident::is_xid_start(c),
                is_identifier_char(c, language),
            ),
            // PHP lexical structure: labels use non-ASCII bytes as-is.
            // https://www.php.net/manual/en/language.variables.basics.php
            // brokk-tree-sitter-php 0.24.4 common/define-grammar.js:1679
            // restricts non-ASCII to these BMP ranges.
            Language::Php => {
                let parser_non_ascii = matches!(c, '\u{80}'..='\u{9f}' | '\u{a1}'..='\u{200a}' | '\u{200c}'..='\u{205f}' | '\u{2061}'..='\u{fefe}' | '\u{ff00}'..='\u{ffff}');
                let start = c.is_ascii_alphabetic() || underscore || parser_non_ascii;
                (start, start || c.is_ascii_digit())
            }
            // Ruby syntax: identifiers and non-ASCII characters.
            // https://docs.ruby-lang.org/en/master/syntax/assignment_rdoc.html
            // tree-sitter-ruby 0.23.1 grammar.js:33-35 excludes JS whitespace.
            Language::Ruby => {
                let parser_space = matches!(c, '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}'..='\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}');
                let start =
                    c.is_ascii_alphabetic() || underscore || (!c.is_ascii() && !parser_space);
                (start, start || c.is_ascii_digit())
            }
        }
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let equivalence_safe = |c: char| !matches!(get_general_category(c), G::Format | G::Control);
    equivalence_safe(first)
        && classify(first).0
        && is_identifier_char(first, language)
        && chars.all(|c| equivalence_safe(c) && classify(c).1 && is_identifier_char(c, language))
}

/// Classify an identifier continuation for the given language.
pub fn is_identifier_char(c: char, language: Language) -> bool {
    // U+2118 and U+212E are the only math or other symbols (Sm, So) in
    // XID_Continue. Scala lexes every Sm and So character as an operator
    // character, so `left\u{2118}right` is three tokens there.
    if language == Language::Scala && matches!(c, '\u{2118}' | '\u{212E}') {
        return false;
    }
    is_unicode_identifier_char(c)
        || (language == Language::Ruby && c == '@')
        // ECMAScript IdentifierPart also admits ZWNJ and ZWJ, which XID_Continue
        // excludes.
        || (matches!(language, Language::JavaScript | Language::TypeScript)
            && matches!(c, '$' | '#' | '\u{200C}' | '\u{200D}'))
}

pub fn identifier_char_at(source: &str, i: usize, language: Language) -> Option<usize> {
    let c = source.get(i..)?.chars().next()?;
    is_identifier_char(c, language).then_some(c.len_utf8())
}

pub fn identifier_char_before(source: &str, i: usize, language: Language) -> Option<usize> {
    let c = source.get(..i)?.chars().next_back()?;
    is_identifier_char(c, language).then_some(c.len_utf8())
}

/// Whether the identifier run `[start, end)` in `source` is (or borders) a
/// Rust raw identifier's `r#` escape prefix: `r#` sits immediately before
/// `start` (the scan landed on the un-escaped tail, e.g. `type` inside
/// `r#type`), or the run is the bare `r` immediately followed by `#` and
/// further identifier characters (the scan landed on the `r`). `r#` is escape
/// syntax, not part of the identifier (#1128), and it is not made of
/// identifier characters, so the generic scan in [`identifier_bounds_at`] cannot
/// see across it on its own.
fn rust_raw_identifier_bounds(
    source: &str,
    start: usize,
    end: usize,
    language: Language,
) -> Option<(usize, usize)> {
    let bytes = source.as_bytes();
    if start >= 2
        && &bytes[start - 2..start] == b"r#"
        && identifier_char_before(source, start - 2, language).is_none()
    {
        return Some((start - 2, end));
    }
    if end - start == 1
        && bytes[start] == b'r'
        && bytes.get(end) == Some(&b'#')
        && identifier_char_at(source, end + 1, language).is_some()
    {
        let mut extended_end = end + 1;
        while let Some(len) = identifier_char_at(source, extended_end, language) {
            extended_end += len;
        }
        return Some((start, extended_end));
    }
    None
}

/// Return the identifier at a cursor. Offsets past EOF clamp to EOF, and offsets
/// inside a UTF-8 character floor to its start. When no identifier character
/// starts at the cursor, only the character immediately before it is tried, so
/// a cursor after a trailing delimiter selects nothing. Rust raw identifiers
/// include `r#`.
pub fn identifier_bounds_at(
    source: &str,
    byte: usize,
    language: Language,
) -> Option<(usize, usize)> {
    if source.is_empty() {
        return None;
    }
    let mut idx = byte.min(source.len());
    while !source.is_char_boundary(idx) {
        idx -= 1;
    }
    if identifier_char_at(source, idx, language).is_none()
        && let Some(len) = identifier_char_before(source, idx, language)
    {
        idx -= len;
    }
    let len = identifier_char_at(source, idx, language)?;
    let mut start = idx;
    while let Some(len) = identifier_char_before(source, start, language) {
        start -= len;
    }
    let mut end = idx + len;
    while let Some(len) = identifier_char_at(source, end, language) {
        end += len;
    }
    if language == Language::Rust
        && let Some(extended) = rust_raw_identifier_bounds(source, start, end, language)
    {
        return Some(extended);
    }
    Some((start, end))
}

pub fn snippet_around_line(
    source: &str,
    line_starts: &[usize],
    line_idx: usize,
    context_lines: usize,
) -> String {
    if line_starts.is_empty() {
        return String::new();
    }
    let snippet_lines = snippet_line_window(line_starts.len(), line_idx, line_idx, context_lines);

    let mut snippet = String::new();
    for idx in snippet_lines {
        let start = line_starts[idx];
        let end = line_starts.get(idx + 1).copied().unwrap_or(source.len());
        snippet.push_str(source.get(start..end).unwrap_or_default());
    }
    snippet
}

pub fn trimmed_snippet_around_line(
    source: &str,
    line_starts: &[usize],
    line_idx: usize,
    context_lines: usize,
) -> String {
    if line_starts.is_empty() {
        return String::new();
    }
    let snippet_lines = snippet_line_window(line_starts.len(), line_idx, line_idx, context_lines);
    let snippet_start = snippet_lines.start;

    let mut buf = String::new();
    for idx in snippet_lines {
        let start = line_starts[idx];
        let end = line_starts.get(idx + 1).copied().unwrap_or(source.len());
        let line = source[start..end]
            .trim_end_matches('\n')
            .trim_end_matches('\r');
        // Separate on every row after the first, so a blank leading row still
        // occupies a row and snippet row N stays table row `snippet_start + N`.
        if idx > snippet_start {
            buf.push('\n');
        }
        buf.push_str(line);
    }
    buf
}

fn snippet_line_window(
    line_count: usize,
    first_line: usize,
    last_line: usize,
    context_lines: usize,
) -> std::ops::Range<usize> {
    first_line.saturating_sub(context_lines)
        ..last_line
            .saturating_add(context_lines)
            .saturating_add(1)
            .min(line_count.max(1))
}

pub fn trimmed_snippet_around_range(
    source: &str,
    line_starts: &[usize],
    start: usize,
    end: usize,
    context_lines: usize,
) -> String {
    let start_line = find_line_index_for_offset(line_starts, start);
    let end_line = find_line_index_for_offset(line_starts, end);
    let snippet_lines = snippet_line_window(line_starts.len(), start_line, end_line, context_lines);

    let snippet_start = *line_starts.get(snippet_lines.start).unwrap_or(&0);
    let snippet_end = line_starts
        .get(snippet_lines.end)
        .copied()
        .unwrap_or(source.len());

    source[snippet_start..snippet_end].trim().to_string()
}

const LOCATION_CONTEXT_LINES: usize = 2;
const LOCATION_LINE_MAX_CHARS: usize = 160;

pub fn render_location_diagnostic(
    source: &str,
    path: &str,
    line: usize,
    column: Option<usize>,
    reason: &str,
    recovery: &str,
) -> String {
    let line_starts = compute_line_starts(source);
    let line_count = line_starts.len();
    let number_width = line_count.max(line).to_string().len();
    let requested = match column {
        Some(column) => format!("{path}:{line}:{column}"),
        None => format!("{path}:{line} (column not supplied)"),
    };
    let mut rendered = format!("{reason}\nRequested location: {requested}\nSource context:");

    if (1..=line_count).contains(&line) {
        let first = line.saturating_sub(LOCATION_CONTEXT_LINES).max(1);
        let last = line.saturating_add(LOCATION_CONTEXT_LINES).min(line_count);
        for current in first..=last {
            let raw = source_line(source, &line_starts, current);
            let requested_character = (current == line).then(|| {
                column
                    .unwrap_or(1)
                    .saturating_sub(1)
                    .min(raw.chars().count())
            });
            let (display, caret) = render_bounded_source_line(raw, requested_character);
            let marker = if current == line { '>' } else { ' ' };
            rendered.push_str(&format!("\n{marker} {current:>number_width$} | {display}"));
            if let Some(caret) = caret {
                rendered.push_str(&format!(
                    "\n  {:>number_width$} | {}^ {}",
                    "",
                    " ".repeat(caret),
                    requested_location_label(line, column, raw.chars().count())
                ));
            }
        }
    } else if line == 0 {
        render_virtual_requested_line(
            &mut rendered,
            number_width,
            line,
            column,
            "requested line is before the first source line",
        );
        for current in 1..=line_count.min(LOCATION_CONTEXT_LINES + 1) {
            let (display, _) =
                render_bounded_source_line(source_line(source, &line_starts, current), None);
            rendered.push_str(&format!("\n  {current:>number_width$} | {display}"));
        }
    } else {
        let first = line_count.saturating_sub(LOCATION_CONTEXT_LINES).max(1);
        for current in first..=line_count {
            let (display, _) =
                render_bounded_source_line(source_line(source, &line_starts, current), None);
            rendered.push_str(&format!("\n  {current:>number_width$} | {display}"));
        }
        render_virtual_requested_line(
            &mut rendered,
            number_width,
            line,
            column,
            "requested line is after the last source line",
        );
    }

    rendered.push_str("\nRecovery: ");
    rendered.push_str(recovery);
    rendered
}

fn source_line<'a>(source: &'a str, line_starts: &[usize], line: usize) -> &'a str {
    let start = line_starts
        .get(line.saturating_sub(1))
        .copied()
        .unwrap_or(0);
    let end = line_starts.get(line).copied().unwrap_or(source.len());
    source
        .get(start..end)
        .unwrap_or_default()
        .trim_end_matches(['\r', '\n'])
}

fn render_bounded_source_line(
    line: &str,
    requested_character: Option<usize>,
) -> (String, Option<usize>) {
    let characters: Vec<char> = line
        .chars()
        .map(|character| if character == '\t' { '→' } else { character })
        .collect();
    let requested_character = requested_character.map(|index| index.min(characters.len()));
    let (start, end) = if characters.len() <= LOCATION_LINE_MAX_CHARS {
        (0, characters.len())
    } else if let Some(requested) = requested_character {
        let start = requested
            .saturating_sub(LOCATION_LINE_MAX_CHARS / 3)
            .min(characters.len() - LOCATION_LINE_MAX_CHARS);
        (start, start + LOCATION_LINE_MAX_CHARS)
    } else {
        (0, LOCATION_LINE_MAX_CHARS)
    };
    let has_prefix = start > 0;
    let has_suffix = end < characters.len();
    let mut display = String::new();
    if has_prefix {
        display.push('…');
    }
    display.extend(&characters[start..end]);
    if has_suffix {
        display.push('…');
    }
    let caret = requested_character.map(|requested| {
        usize::from(has_prefix) + requested.saturating_sub(start).min(end - start)
    });
    (display, caret)
}

fn requested_location_label(line: usize, column: Option<usize>, line_chars: usize) -> String {
    match column {
        Some(0) => {
            format!("requested line {line}, column 0 (before column 1)")
        }
        Some(column) if column > line_chars.saturating_add(1) => format!(
            "requested line {line}, column {column} (past line end at column {})",
            line_chars + 1
        ),
        Some(column) => format!("requested line {line}, column {column}"),
        None => format!("requested line {line}; column not supplied (marker at column 1)"),
    }
}

fn render_virtual_requested_line(
    rendered: &mut String,
    number_width: usize,
    line: usize,
    column: Option<usize>,
    boundary_note: &str,
) {
    rendered.push_str(&format!(
        "\n> {line:>number_width$} | [{boundary_note}]\n  {:>number_width$} | ^ {}",
        "",
        match column {
            Some(column) => format!("requested line {line}, column {column}"),
            None => format!("requested line {line}; column not supplied"),
        }
    ));
}

#[cfg(test)]
mod tests {
    use super::{compute_line_starts, render_location_diagnostic, trimmed_snippet_around_line};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18547: identifier cursors truncated Unicode and raw identifiers")]
    fn unicode_identifier_cursor_boundaries() {
        use crate::analyzer::Language;
        for offset in 0..=5 {
            assert_eq!(
                super::identifier_bounds_at("café", offset, Language::Rust),
                Some((0, 5))
            );
        }
        for offset in 0..=7 {
            assert_eq!(
                super::identifier_bounds_at("r#café", offset, Language::Rust),
                Some((0, 7))
            );
        }
        assert_eq!(
            super::identifier_bounds_at("$café", 3, Language::JavaScript),
            Some((0, 6))
        );
    }

    #[test]
    fn allocation_free_line_lookup_handles_mixed_endings() {
        let source = "a\r\nb\rc\n";
        let expected = [0, 0, 0, 1, 1, 2, 2, 3];
        for (offset, line) in expected.into_iter().enumerate() {
            assert_eq!(super::line_index_for_content_offset(source, offset), line);
        }
    }

    #[test]
    #[hardwon("#14199: distinct diagnostic sites repeatedly counted the same long-line prefix")]
    fn ordered_columns_count_a_long_unicode_line_once() {
        let source = "a\u{e9}\u{1f600}".repeat(4096);
        let starts = compute_line_starts(&source);
        let mut cursor = super::LineColumnCursor::new(&source, &starts);
        for (column, (offset, _)) in source.char_indices().enumerate() {
            assert_eq!(cursor.position(offset), (1, column + 1));
            assert_eq!(cursor.position(offset), (1, column + 1));
        }
        assert_eq!(cursor.position(source.len() + 1), (1, 3 * 4096 + 1));
        assert_eq!(cursor.inspected_bytes, source.len());
    }

    #[test]
    #[hardwon("cb3037430087: trimming a snippet dropped blank rows before its first content row")]
    fn trimmed_snippet_keeps_blank_rows_before_the_first_content_row() {
        let source = "\n\n\n";
        let starts = compute_line_starts(source);
        assert_eq!(vec![0, 1, 2, 3], starts);
        assert_eq!("\n", trimmed_snippet_around_line(source, &starts, 0, 1));

        let source = "\n\nlast";
        let starts = compute_line_starts(source);
        assert_eq!(
            "\n\nlast",
            trimmed_snippet_around_line(source, &starts, 2, 2)
        );
    }

    #[test]
    fn location_diagnostic_marks_unicode_character_column_with_context() {
        let rendered = render_location_diagnostic(
            "one\nαβ target\nthree\nfour\n",
            "src/demo.rs",
            2,
            Some(4),
            "no target at location",
            "move the target to a declaration token",
        );

        assert!(rendered.contains("Requested location: src/demo.rs:2:4"));
        assert!(rendered.contains("  1 | one"));
        assert!(rendered.contains("> 2 | αβ target"));
        assert!(rendered.contains("|    ^ requested line 2, column 4"));
        assert!(rendered.contains("  3 | three"));
        assert!(rendered.contains("Recovery: move the target"));
    }

    #[test]
    fn location_diagnostic_marks_omitted_and_past_end_columns_truthfully() {
        let line_only = render_location_diagnostic(
            "first\nsecond\nthird",
            "demo.rs",
            2,
            None,
            "no declaration",
            "retry",
        );
        assert!(line_only.contains("demo.rs:2 (column not supplied)"));
        assert!(line_only.contains("column not supplied (marker at column 1)"));

        let past_end =
            render_location_diagnostic("short", "demo.rs", 1, Some(99), "invalid column", "retry");
        assert!(past_end.contains("requested line 1, column 99 (past line end at column 6)"));
    }

    #[test]
    fn location_diagnostic_bounds_long_lines_around_requested_column() {
        let source = "x".repeat(500);
        let rendered =
            render_location_diagnostic(&source, "generated.rs", 1, Some(400), "no target", "retry");

        assert!(rendered.contains("…"));
        assert!(rendered.contains("requested line 1, column 400"));
        assert!(rendered.len() < 400, "{rendered}");
    }

    #[test]
    fn location_diagnostic_shows_nearest_boundary_for_invalid_line() {
        let before = render_location_diagnostic(
            "one\ntwo\nthree",
            "demo.rs",
            0,
            Some(1),
            "invalid line",
            "retry",
        );
        assert!(before.contains("> 0 | [requested line is before the first source line]"));
        assert!(before.contains("  1 | one"));

        let after = render_location_diagnostic(
            "one\ntwo\nthree",
            "demo.rs",
            8,
            Some(2),
            "invalid line",
            "retry",
        );
        assert!(after.contains("  2 | two"));
        assert!(after.contains("  3 | three"));
        assert!(after.contains("> 8 | [requested line is after the last source line]"));
    }
}

/// Generative properties for the line table and the byte-offset helpers built
/// on top of it.
///
/// The historical defects these cover are all convention mismatches at a seam:
/// a CRLF pair counted as two terminators, a CR-only file whose line count came
/// from `str::lines`, and a byte offset that landed inside a UTF-8 code point
/// and was then used to slice. The generators therefore build content out of
/// line-terminator atoms (`\n`, `\r\n`, lone `\r`) interleaved with characters
/// that are 1, 2, 3, and 4 UTF-8 bytes wide.
#[cfg(test)]
mod text_utils_properties {
    use super::{
        compute_line_starts, compute_line_starts_bounded, find_line_index_for_offset,
        identifier_bounds_at, line_column_for_offset, render_location_diagnostic,
        snippet_around_line, trimmed_snippet_around_line, trimmed_snippet_around_range,
    };
    use proptest::prelude::*;

    /// Atoms whose concatenations reproduce every line-ending and code-point
    /// width combination the line table claims to support.
    const CONTENT_ATOMS: &[&str] = &[
        "\n",
        "\r\n",
        "\r",
        "a",
        "xyz",
        "\u{e9}",
        "\u{4e16}",
        "\u{1f600}",
    ];

    /// Shapes a uniform concatenation reaches only rarely: an empty file, a
    /// file that is only terminators, and a lone CR at end of file.
    const CONTENT_EDGE_CASES: &[&str] = &[
        "",
        "\n",
        "\r",
        "\r\n",
        "a\n",
        "a\r",
        "a\r\n",
        "\n\n\n",
        "\r\r\r",
        "\r\n\r\n",
        "\u{1f600}\r\n",
        "a\rb\r\n\u{e9}\nd",
    ];

    const IDENTIFIER_ATOMS: &[&str] = &[
        "a",
        "xyz",
        "foo_bar",
        "9",
        "_",
        " ",
        ".",
        "(",
        "\n",
        "\r\n",
        "\r",
        "\u{e9}",
        "\u{4e16}",
        "\u{1f600}",
    ];

    fn content() -> impl Strategy<Value = String> {
        prop_oneof![
            3 => prop::sample::select(CONTENT_EDGE_CASES.to_vec()).prop_map(|atom| atom.to_string()),
            7 => prop::collection::vec(prop::sample::select(CONTENT_ATOMS.to_vec()), 0..12)
                .prop_map(|atoms| atoms.concat()),
        ]
    }

    fn identifier_content() -> impl Strategy<Value = String> {
        prop::collection::vec(prop::sample::select(IDENTIFIER_ATOMS.to_vec()), 0..10)
            .prop_map(|atoms| atoms.concat())
    }

    fn char_boundaries(content: &str) -> Vec<usize> {
        (0..=content.len())
            .filter(|&offset| content.is_char_boundary(offset))
            .collect()
    }

    /// Count lines with a CR state machine rather than with the lookahead
    /// [`compute_line_starts`] uses, so a defect in the lookahead cannot hide
    /// inside a shared expectation. A file always has at least one line; a CRLF
    /// pair is one terminator, counted at the CR.
    fn expected_line_count(content: &str) -> usize {
        let mut lines = 1usize;
        let mut previous_was_cr = false;
        for ch in content.chars() {
            match ch {
                '\r' => {
                    lines += 1;
                    previous_was_cr = true;
                }
                '\n' => {
                    if !previous_was_cr {
                        lines += 1;
                    }
                    previous_was_cr = false;
                }
                _ => previous_was_cr = false,
            }
        }
        lines
    }

    /// Build the same table by pushing a start after every CR and then, when an
    /// LF follows, correcting that start instead of peeking ahead first.
    fn reference_line_starts(content: &str) -> Vec<usize> {
        let mut starts = vec![0usize];
        let mut previous_was_cr = false;
        for (index, ch) in content.char_indices() {
            match ch {
                '\r' => {
                    starts.push(index + 1);
                    previous_was_cr = true;
                }
                '\n' => {
                    if previous_was_cr {
                        *starts
                            .last_mut()
                            .expect("the table always holds the file start") = index + 1;
                    } else {
                        starts.push(index + 1);
                    }
                    previous_was_cr = false;
                }
                _ => previous_was_cr = false,
            }
        }
        starts
    }

    fn previous_char_boundary(content: &str, offset: usize) -> usize {
        (0..=offset.min(content.len()))
            .rev()
            .find(|&candidate| content.is_char_boundary(candidate))
            .expect("offset 0 is always a char boundary")
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// The table starts at 0, strictly increases, sits on char boundaries,
        /// and holds exactly one entry per line under the mixed-ending
        /// convention.
        #[test]
        fn compute_line_starts_matches_an_independent_line_table(content in content()) {
            let starts = compute_line_starts(&content);
            let exact_bytes = starts.len() * std::mem::size_of::<usize>();
            prop_assert!(compute_line_starts_bounded(&content, 0).is_none());
            prop_assert!(compute_line_starts_bounded(&content, exact_bytes - 1).is_none());
            let bounded = compute_line_starts_bounded(&content, exact_bytes).unwrap();
            prop_assert_eq!(bounded.capacity() * std::mem::size_of::<usize>(), exact_bytes);
            prop_assert_eq!(&bounded, &reference_line_starts(&content));

            prop_assert_eq!(starts.first().copied(), Some(0), "table for {:?}", content);
            for window in starts.windows(2) {
                prop_assert!(
                    window[0] < window[1],
                    "line starts must strictly increase, got {starts:?} for {content:?}"
                );
            }
            for &start in &starts {
                prop_assert!(
                    start <= content.len(),
                    "line start {start} past end of {content:?}"
                );
                prop_assert!(
                    content.is_char_boundary(start),
                    "line start {start} is inside a code point of {content:?}"
                );
            }
            prop_assert_eq!(
                starts.len(),
                expected_line_count(&content),
                "line count for {:?}",
                content
            );
            prop_assert_eq!(
                &starts,
                &reference_line_starts(&content),
                "line table for {:?}",
                content
            );
        }

        /// Every char-boundary offset resolves to the line whose table range
        /// contains it, and the reported column counts chars from that line
        /// start. Offsets past end of file clamp instead of panicking.
        #[test]
        fn line_lookups_agree_with_the_line_table(content in content()) {
            let starts = compute_line_starts(&content);

            let mut cursor = super::LineColumnCursor::new(&content, &starts);
            for offset in char_boundaries(&content) {
                let index = find_line_index_for_offset(&starts, offset);
                prop_assert!(
                    index < starts.len(),
                    "line index {index} out of table {starts:?} for offset {offset}"
                );
                prop_assert!(
                    starts[index] <= offset,
                    "line {index} starts after offset {offset} in {content:?}"
                );
                if let Some(&next) = starts.get(index + 1) {
                    prop_assert!(
                        offset < next,
                        "offset {offset} belongs to a later line than {index} in {content:?}"
                    );
                }

                let (line, column) = line_column_for_offset(&content, &starts, offset);
                prop_assert_eq!(cursor.position(offset), (line, column));
                prop_assert_eq!(
                    line,
                    index + 1,
                    "1-based line disagrees with the table at offset {} of {:?}",
                    offset,
                    content
                );
                prop_assert_eq!(
                    column,
                    content[starts[index]..offset].chars().count() + 1,
                    "column at offset {} of {:?}",
                    offset,
                    content
                );
            }

            let at_eof = line_column_for_offset(&content, &starts, content.len());
            for past_eof in [1usize, 7, 1024] {
                prop_assert_eq!(
                    line_column_for_offset(&content, &starts, content.len() + past_eof),
                    at_eof,
                    "offset {} past end of {:?} must clamp to end of file",
                    content.len() + past_eof,
                    content
                );
            }
        }

        /// An offset inside a UTF-8 code point resolves as if it were the start
        /// of that code point instead of panicking or slicing mid-char.
        #[test]
        fn line_column_snaps_offsets_inside_a_code_point(content in content()) {
            let starts = compute_line_starts(&content);

            for offset in 0..=content.len() {
                if content.is_char_boundary(offset) {
                    continue;
                }
                prop_assert_eq!(
                    line_column_for_offset(&content, &starts, offset),
                    line_column_for_offset(
                        &content,
                        &starts,
                        previous_char_boundary(&content, offset)
                    ),
                    "offset {} inside a code point of {:?}",
                    offset,
                    content
                );
            }
        }

        /// One output row per table row in range.
        #[test]
        fn trimmed_snippets_keep_one_row_per_line(
            content in content(),
            line_idx in 0usize..20,
            context_lines in 0usize..4,
        ) {
            let starts = compute_line_starts(&content);
            let trimmed = trimmed_snippet_around_line(&content, &starts, line_idx, context_lines);

            let first = line_idx.saturating_sub(context_lines);
            let last = (line_idx + context_lines).min(starts.len() - 1);
            if first > last {
                prop_assert!(trimmed.is_empty(), "expected no rows, got {trimmed:?}");
                return Ok(());
            }
            prop_assert_eq!(
                trimmed.split('\n').count(),
                last - first + 1,
                "rows {}..={} of {:?} rendered as {:?}",
                first,
                last,
                content,
                trimmed
            );
        }



        #[test]
        fn identifier_spans_are_bounded_char_boundary_slices(content in identifier_content()) {
            for offset in 0..=content.len() + 3 {
                for language in [crate::analyzer::Language::Rust, crate::analyzer::Language::JavaScript] {
                    if let Some((start, end)) = identifier_bounds_at(&content, offset, language) {
                        prop_assert!(start < end && end <= content.len());
                        prop_assert!(content.is_char_boundary(start) && content.is_char_boundary(end));
                    }
                }
            }
        }

        #[test]
        fn snippets_are_contiguous_slices_of_the_source(
            content in content(),
            line_idx in 0usize..20,
            context_lines in 0usize..4,
        ) {
            let starts = compute_line_starts(&content);
            let snippet = snippet_around_line(&content, &starts, line_idx, context_lines);

            let first = line_idx.saturating_sub(context_lines);
            let last = (line_idx + context_lines).min(starts.len() - 1);
            let expected = if first > last {
                ""
            } else {
                let end = starts.get(last + 1).copied().unwrap_or(content.len());
                &content[starts[first]..end]
            };
            prop_assert_eq!(
                snippet.as_str(),
                expected,
                "rows {}..={} of {:?}",
                first,
                last,
                content
            );
        }

        #[test]
        fn trimmed_snippets_drop_line_terminators(
            content in content(),
            line_idx in 0usize..20,
            context_lines in 0usize..4,
        ) {
            let starts = compute_line_starts(&content);
            let trimmed = trimmed_snippet_around_line(&content, &starts, line_idx, context_lines);

            prop_assert!(
                !trimmed.contains('\r'),
                "trimmed snippet {trimmed:?} of {content:?} kept a CR"
            );
            for line in trimmed.split('\n') {
                prop_assert!(
                    content.contains(line),
                    "trimmed line {line:?} is not a slice of {content:?}"
                );
            }
        }

        #[test]
        fn trimmed_snippet_around_range_returns_a_source_substring(
            content in content(),
            first in 0usize..64,
            second in 0usize..64,
            context_lines in 0usize..3,
        ) {
            let starts = compute_line_starts(&content);
            let start = first.min(second);
            let end = first.max(second);
            let snippet =
                trimmed_snippet_around_range(&content, &starts, start, end, context_lines);

            prop_assert!(
                content.contains(snippet.as_str()),
                "snippet {snippet:?} for {start}..{end} is not a slice of {content:?}"
            );
        }

        #[test]
        fn render_location_diagnostic_accepts_any_requested_location(
            content in content(),
            line in 0usize..24,
            column in prop::option::of(0usize..24),
        ) {
            let rendered = render_location_diagnostic(
                &content,
                "src/demo.rs",
                line,
                column,
                "no target at location",
                "move the target to a declaration token",
            );
            prop_assert!(
                rendered.ends_with("Recovery: move the target to a declaration token"),
                "diagnostic for line {line} column {column:?} of {content:?}: {rendered}"
            );
            prop_assert!(
                rendered.contains(&format!("{line}")),
                "diagnostic omitted the requested line {line}: {rendered}"
            );
        }
    }
}
