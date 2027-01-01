//! Go build constraints (#9048).
//!
//! A Go file's build constraint is its `_GOOS`/`_GOARCH` filename suffix and
//! its `//go:build` header directive (or, without one, its legacy `// +build`
//! lines), conjoined. Structure selects the directive comments; the directive
//! text itself is a small expression language over build tags that the Go
//! grammar does not parse, so it is parsed here as the value of that comment.
//!
//! Two questions are answered from it. Under one selected configuration, is
//! the file compiled? And, independent of any host, for which GOOS and GOARCH
//! can the file be compiled at all?

use std::path::Path;

use tree_sitter::Node;

use crate::package_discovery::GoBuildConfiguration;
use crate::packages::{
    KNOWN_GOARCH, KNOWN_GOOS, UNIX_GOOS, goos_satisfies_tag, source_filename_target,
};

/// One parsed build-constraint expression over build tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoBuildExpr {
    Tag(String),
    Not(Box<GoBuildExpr>),
    And(Box<GoBuildExpr>, Box<GoBuildExpr>),
    Or(Box<GoBuildExpr>, Box<GoBuildExpr>),
}

/// Nesting beyond this is refused as invalid, which also bounds the recursive
/// parser and evaluator below.
const MAX_EXPRESSION_DEPTH: usize = 64;

/// Free tags beyond this make the per-target scope unknown instead of
/// enumerating every assignment.
const MAX_FREE_TAGS: usize = 10;

/// The build-constraint directive comments of one file, as `go/build` reads
/// its header: top-level line comments before the package clause, each
/// starting its line, that are `//go:build` or `// +build` directives. A
/// matching comment inside a block comment, after a block comment on its line
/// or after the package clause cannot constrain the file. A `// +build` line
/// counts only when a blank line follows it before the first line that is not
/// a `//` comment.
pub fn go_build_constraint_comments<'s>(root: Node<'_>, source: &'s str) -> Vec<&'s str> {
    let mut comments = Vec::new();
    let mut pending_plus_build = Vec::new();
    let mut plus_build_open = true;
    let mut previous_end = 0;
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        // Only white space separates top-level header nodes, so a second line
        // break in the gap ends a blank line.
        if source[previous_end..child.start_byte()]
            .matches('\n')
            .count()
            >= 2
        {
            comments.append(&mut pending_plus_build);
        }
        if child.kind() == "package_clause" {
            break;
        }
        let comment = &source[child.start_byte()..child.end_byte()];
        if comment.chars().all(char::is_whitespace) {
            // The grammar reports non-ASCII white space such as U+00A0 as an
            // error node; `go/build` trims it from a blank line.
            continue;
        }
        previous_end = child.end_byte();
        if child.kind() != "comment" || comment.starts_with("/*") {
            // This line does not start with `//`, so later `// +build` lines
            // fall outside the header `go/build` keeps.
            plus_build_open = false;
            pending_plus_build.clear();
            continue;
        }
        // go/build drops a leading UTF-8 byte order mark before reading the
        // header; the grammar skips it but counts it in the column.
        let line_start = child.start_byte() - child.start_position().column;
        if !source[line_start..child.start_byte()]
            .chars()
            .enumerate()
            .all(|(index, ch)| {
                ch.is_whitespace() || (line_start == 0 && index == 0 && ch == '\u{feff}')
            })
        {
            continue;
        }
        if directive_tail(comment, GO_BUILD).is_some() {
            comments.push(comment);
        } else if plus_build_open && plus_build_tail(comment).is_some() {
            pending_plus_build.push(comment);
        }
    }
    comments
}

const GO_BUILD: &str = "//go:build";

fn directive_tail<'s>(comment: &'s str, directive: &str) -> Option<&'s str> {
    comment
        .strip_prefix(directive)
        .filter(|tail| tail.chars().next().is_none_or(char::is_whitespace))
}

/// The expression of a `// +build` line. White space between `//` and
/// `+build` is optional, as in `go/build/constraint`.
fn plus_build_tail(comment: &str) -> Option<&str> {
    directive_tail(comment.strip_prefix("//")?.trim_start(), "+build")
}

/// The build constraint of one file: its filename suffix conjoined with its
/// directive. `Ok(None)` means the file is unconstrained; `Err` carries the
/// directive text Go would reject.
pub fn go_file_build_constraint(
    path: &Path,
    directives: &[&str],
) -> Result<Option<GoBuildExpr>, String> {
    let go_build: Vec<&str> = directives
        .iter()
        .filter_map(|comment| directive_tail(comment, GO_BUILD))
        .collect();
    let directive = match go_build.as_slice() {
        [] => {
            let mut lines = None;
            for tail in directives
                .iter()
                .filter_map(|comment| plus_build_tail(comment))
            {
                // Without a //go:build line every directive is a // +build
                // line. Go reads any number of them; refusing more than
                // MAX_PLUS_BUILD_LINES bounds the conjunction's depth and
                // leaves the file's constraint unknown.
                if lines.is_none() && directives.len() > MAX_PLUS_BUILD_LINES {
                    return Err(tail.trim().to_owned());
                }
                let line = parse_plus_build_line(tail).ok_or_else(|| tail.trim().to_owned())?;
                lines = Some(and_option(lines, line));
            }
            lines
        }
        [tail] => Some(parse_go_build(tail).ok_or_else(|| tail.trim().to_owned())?),
        _ => return Err(go_build.join(" ")),
    };
    let (os, arch) = source_filename_target(path);
    let filename = [os, arch]
        .into_iter()
        .flatten()
        .map(|tag| GoBuildExpr::Tag(tag.to_owned()))
        .reduce(|left, right| GoBuildExpr::And(Box::new(left), Box::new(right)));
    Ok(match (filename, directive) {
        (Some(filename), Some(directive)) => {
            Some(GoBuildExpr::And(Box::new(filename), Box::new(directive)))
        }
        (filename, directive) => filename.or(directive),
    })
}

fn and_option(left: Option<GoBuildExpr>, right: GoBuildExpr) -> GoBuildExpr {
    match left {
        Some(left) => GoBuildExpr::And(Box::new(left), Box::new(right)),
        None => right,
    }
}

/// A build tag character as `go/build/constraint` lexes one: a Unicode letter
/// or decimal digit, `_` or `.`.
fn is_tag_char(ch: char) -> bool {
    use brokk_bifrost_core::text_utils::{is_unicode_decimal_digit, is_unicode_letter};
    ch == '_' || ch == '.' || is_unicode_letter(ch) || is_unicode_decimal_digit(ch)
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.chars().all(is_tag_char)
}

/// `go/build/constraint` refuses a `// +build` line with more `,` and space
/// operators than this, and `go/build` then skips that line.
const MAX_PLUS_BUILD_OPERATORS: usize = 100;

/// Bifrost refuses a header with more `// +build` lines than this; Go has no
/// such limit.
const MAX_PLUS_BUILD_LINES: usize = 1000;

/// One legacy `// +build` line: space-separated alternatives of
/// comma-separated terms, each an optionally negated tag. `None` is a line
/// `go/build/constraint` reads with the tag `ignore` for a malformed term or
/// an empty line, or skips as too complex. Which header lines `go/build` reads
/// also depends on spellings and blank lines that
/// [`go_build_constraint_comments`] does not model, so such a line leaves the
/// file's constraint unknown instead of letting the other lines decide it.
fn parse_plus_build_line(line: &str) -> Option<GoBuildExpr> {
    let mut operators = 0;
    let mut alternatives = None;
    for field in line.split_whitespace() {
        let mut terms = None;
        for term in field.split(',') {
            let (negated, tag) = match term.strip_prefix('!') {
                Some(tag) => (true, tag),
                None => (false, term),
            };
            if !valid_tag(tag) {
                return None;
            }
            let tag = GoBuildExpr::Tag(tag.to_owned());
            let term = if negated {
                GoBuildExpr::Not(Box::new(tag))
            } else {
                tag
            };
            if terms.is_some() {
                operators += 1;
                // Stop before the expression grows past the limit, so a long
                // line is refused with bounded work and recursion depth.
                if operators > MAX_PLUS_BUILD_OPERATORS {
                    return None;
                }
            }
            terms = Some(and_option(terms, term));
        }
        let term = terms.expect("str::split yields at least one term");
        if alternatives.is_some() {
            operators += 1;
            if operators > MAX_PLUS_BUILD_OPERATORS {
                return None;
            }
        }
        alternatives = Some(match alternatives {
            Some(left) => GoBuildExpr::Or(Box::new(left), Box::new(term)),
            None => term,
        });
    }
    alternatives
}

/// `go/build/constraint` refuses a `//go:build` expression with more
/// operands than this.
const MAX_GO_BUILD_OPERANDS: usize = 1000;

/// One `//go:build` expression: `||` binds loosest, then `&&`, then `!`.
/// Only spaces and tabs separate tokens, as in `go/build/constraint`; the
/// caller has already trimmed surrounding Unicode white space as it does.
fn parse_go_build(text: &str) -> Option<GoBuildExpr> {
    let mut tokens = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let token_len = if rest.starts_with("&&") || rest.starts_with("||") {
            2
        } else if rest.starts_with(['!', '(', ')']) {
            1
        } else {
            rest.find(|ch: char| !is_tag_char(ch)).unwrap_or(rest.len())
        };
        if token_len == 0 {
            return None;
        }
        tokens.push(&rest[..token_len]);
        rest = rest[token_len..].trim_start_matches([' ', '\t']);
    }
    let mut parser = GoBuildParser {
        tokens,
        next: 0,
        operands: 0,
    };
    let expr = parser.or(0)?;
    (parser.next == parser.tokens.len()).then_some(expr)
}

struct GoBuildParser<'s> {
    tokens: Vec<&'s str>,
    next: usize,
    /// Operands parsed so far, counted as `go/build/constraint` counts them.
    operands: usize,
}

impl<'s> GoBuildParser<'s> {
    fn peek(&self) -> Option<&'s str> {
        self.tokens.get(self.next).copied()
    }

    fn or(&mut self, depth: usize) -> Option<GoBuildExpr> {
        let mut left = self.and(depth)?;
        while self.peek() == Some("||") {
            self.next += 1;
            left = GoBuildExpr::Or(Box::new(left), Box::new(self.and(depth)?));
        }
        Some(left)
    }

    fn and(&mut self, depth: usize) -> Option<GoBuildExpr> {
        let mut left = self.not(depth)?;
        while self.peek() == Some("&&") {
            self.next += 1;
            left = GoBuildExpr::And(Box::new(left), Box::new(self.not(depth)?));
        }
        Some(left)
    }

    fn not(&mut self, depth: usize) -> Option<GoBuildExpr> {
        self.operands += 1;
        if self.operands > MAX_GO_BUILD_OPERANDS {
            return None;
        }
        if self.peek() == Some("!") {
            self.next += 1;
            // Go rejects a double negation.
            if self.peek() == Some("!") {
                return None;
            }
            return Some(GoBuildExpr::Not(Box::new(self.atom(depth)?)));
        }
        self.atom(depth)
    }

    fn atom(&mut self, depth: usize) -> Option<GoBuildExpr> {
        let token = self.peek()?;
        self.next += 1;
        if token == "(" {
            if depth >= MAX_EXPRESSION_DEPTH {
                return None;
            }
            let expr = self.or(depth + 1)?;
            if self.peek() != Some(")") {
                return None;
            }
            self.next += 1;
            return Some(expr);
        }
        valid_tag(token).then(|| GoBuildExpr::Tag(token.to_owned()))
    }
}

impl GoBuildExpr {
    /// Kleene evaluation: `None` from a tag is unknown and stays unknown
    /// unless the other operand decides the result.
    pub fn eval(&self, tag: &mut impl FnMut(&str) -> Option<bool>) -> Option<bool> {
        match self {
            Self::Tag(name) => tag(name),
            Self::Not(inner) => inner.eval(tag).map(|value| !value),
            Self::And(left, right) => match (left.eval(tag), right.eval(tag)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            Self::Or(left, right) => match (left.eval(tag), right.eval(tag)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
        }
    }

    fn tags<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Tag(name) => {
                if !out.contains(&name.as_str()) {
                    out.push(name);
                }
            }
            Self::Not(inner) => inner.tags(out),
            Self::And(left, right) | Self::Or(left, right) => {
                left.tags(out);
                right.tags(out);
            }
        }
    }

    /// The canonical `//go:build` spelling, with only the parentheses the
    /// operator precedence requires.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.render_into(&mut out, 0);
        out
    }

    /// `level` is the binding strength the context requires: 0 for `||`,
    /// 1 for `&&`, 2 for an operand of `!`.
    fn render_into(&self, out: &mut String, level: u8) {
        let (own, separator) = match self {
            Self::Tag(name) => {
                out.push_str(name);
                return;
            }
            Self::Not(inner) => {
                out.push('!');
                inner.render_into(out, 2);
                return;
            }
            Self::And(..) => (1, " && "),
            Self::Or(..) => (0, " || "),
        };
        let (Self::And(left, right) | Self::Or(left, right)) = self else {
            unreachable!("binary operators only")
        };
        let parenthesize = own < level;
        if parenthesize {
            out.push('(');
        }
        // Both operators are associative, so an operand of the same operator
        // needs no parentheses on either side.
        left.render_into(out, own);
        out.push_str(separator);
        right.render_into(out, own);
        if parenthesize {
            out.push(')');
        }
    }
}

/// The value of one build tag when building for `build`, as `go/build`
/// matches it. Release (`go1.N`) and experiment tags depend on the toolchain
/// version, which the selected configuration does not fix, so they are unknown.
pub fn go_tag_under(build: &GoBuildConfiguration, tag: &str) -> Option<bool> {
    if goos_satisfies_tag(&build.goos, tag) || tag == build.goarch {
        return Some(true);
    }
    match tag {
        "unix" => Some(UNIX_GOOS.contains(&build.goos.as_str())),
        "cgo" => Some(build.cgo_enabled),
        "gc" => Some(true),
        "gccgo" => Some(false),
        _ if build.tags.iter().any(|selected| selected == tag) => Some(true),
        _ if tag.starts_with("go1.") || tag.starts_with("goexperiment.") => None,
        _ => Some(false),
    }
}

/// The set of target values one axis admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoTargetScope {
    /// Every known value: the constraint does not restrict this axis.
    Any,
    /// Exactly these known values, in the order of the known-value table.
    /// Empty when no target satisfies the constraint.
    Only(Vec<&'static str>),
    /// The constraint is invalid or too large to enumerate.
    Unknown,
}

/// For which GOOS and for which GOARCH the constraint can be satisfied by some
/// choice of every other tag. This depends on the file alone, never on the host
/// or the selected configuration.
pub fn go_target_scopes(
    constraint: &Result<Option<GoBuildExpr>, String>,
) -> (GoTargetScope, GoTargetScope) {
    let expr = match constraint {
        Ok(None) => return (GoTargetScope::Any, GoTargetScope::Any),
        Ok(Some(expr)) => expr,
        Err(_) => return (GoTargetScope::Unknown, GoTargetScope::Unknown),
    };
    let mut tags = Vec::new();
    expr.tags(&mut tags);
    let free: Vec<&str> = tags
        .into_iter()
        .filter(|tag| *tag != "unix" && !KNOWN_GOOS.contains(tag) && !KNOWN_GOARCH.contains(tag))
        .collect();
    if free.len() > MAX_FREE_TAGS {
        return (GoTargetScope::Unknown, GoTargetScope::Unknown);
    }
    let mut os_admitted = vec![false; KNOWN_GOOS.len()];
    let mut arch_admitted = vec![false; KNOWN_GOARCH.len()];
    for (os_index, goos) in KNOWN_GOOS.iter().enumerate() {
        for (arch_index, goarch) in KNOWN_GOARCH.iter().enumerate() {
            if os_admitted[os_index] && arch_admitted[arch_index] {
                continue;
            }
            let satisfiable = (0..1_u32 << free.len()).any(|assignment| {
                let mut value = |tag: &str| {
                    Some(
                        if let Some(bit) = free.iter().position(|free| *free == tag) {
                            assignment & (1 << bit) != 0
                        } else if tag == "unix" {
                            UNIX_GOOS.contains(goos)
                        } else if KNOWN_GOOS.contains(&tag) {
                            goos_satisfies_tag(goos, tag)
                        } else {
                            tag == *goarch
                        },
                    )
                };
                expr.eval(&mut value) == Some(true)
            });
            if satisfiable {
                os_admitted[os_index] = true;
                arch_admitted[arch_index] = true;
            }
        }
    }
    let scope = |known: &[&'static str], admitted: &[bool]| {
        if admitted.iter().all(|admitted| *admitted) {
            GoTargetScope::Any
        } else {
            GoTargetScope::Only(
                known
                    .iter()
                    .zip(admitted)
                    .filter_map(|(value, admitted)| admitted.then_some(*value))
                    .collect(),
            )
        }
    };
    (
        scope(KNOWN_GOOS, &os_admitted),
        scope(KNOWN_GOARCH, &arch_admitted),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// How `go list` (Go 1.26.11, GOOS=linux GOARCH=amd64) classifies one file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[allow(clippy::enum_variant_names, reason = "named after go list's fields")]
    enum Listed {
        GoFiles,
        IgnoredGoFiles,
        InvalidGoFiles,
    }

    fn listed(source: &str) -> Listed {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar");
        let tree = parser.parse(source, None).expect("Go tree");
        let directives = go_build_constraint_comments(tree.root_node(), source);
        match go_file_build_constraint(Path::new("a.go"), &directives) {
            Ok(None) => Listed::GoFiles,
            Ok(Some(expr)) => {
                match expr.eval(&mut |tag| Some(matches!(tag, "linux" | "amd64" | "unix" | "gc"))) {
                    Some(true) => Listed::GoFiles,
                    Some(false) => Listed::IgnoredGoFiles,
                    None => unreachable!("every tag is known"),
                }
            }
            Err(_) => Listed::InvalidGoFiles,
        }
    }

    #[test]
    #[hardwon(
        "#23547: //go:build lexing accepted Unicode white space between tokens and non-letter tags, and an overlong // +build line built an unbounded expression"
    )]
    fn build_constraint_expressions_classify_files_like_go_list() {
        use Listed::*;
        let wide = |count: usize| vec!["windows"; count].join(" || ");
        let plus = |words: &[&str]| words.join(" ");
        let cases: Vec<(String, Listed)> = vec![
            ("//go:build windows\n\npackage p\n".into(), IgnoredGoFiles),
            (
                "//go:build linux\u{a0}&&\u{a0}windows\n\npackage p\n".into(),
                InvalidGoFiles,
            ),
            (
                "//go:build\u{a0}windows\u{a0}\n\npackage p\n".into(),
                IgnoredGoFiles,
            ),
            (
                "//go:build windows\r\n\r\npackage p\r\n".into(),
                IgnoredGoFiles,
            ),
            (
                "//go:build linux\r&&\rwindows\n\npackage p\n".into(),
                InvalidGoFiles,
            ),
            (
                "//go:build linux\u{b}&&\u{c}windows\n\npackage p\n".into(),
                InvalidGoFiles,
            ),
            ("//go:build \u{b2}\n\npackage p\n".into(), InvalidGoFiles),
            ("//go:build \u{216b}\n\npackage p\n".into(), InvalidGoFiles),
            ("//go:build a\u{345}\n\npackage p\n".into(), InvalidGoFiles),
            (
                "//go:build \u{e9}t\u{e9}\n\npackage p\n".into(),
                IgnoredGoFiles,
            ),
            (
                format!("//go:build {}\n\npackage p\n", wide(1000)),
                IgnoredGoFiles,
            ),
            (
                format!("//go:build {}\n\npackage p\n", wide(1001)),
                InvalidGoFiles,
            ),
            (
                "//go:build linux\n//go:build windows\n\npackage p\n".into(),
                InvalidGoFiles,
            ),
            (
                "//go:build linux\n// +build windows\n\npackage p\n".into(),
                GoFiles,
            ),
            (
                format!(
                    "//go:build linux\n{}\npackage p\n",
                    "// +build windows\n".repeat(1001)
                ),
                GoFiles,
            ),
            ("// +build windows\n\npackage p\n".into(), IgnoredGoFiles),
            (
                "// +build\u{a0}windows\n\npackage p\n".into(),
                IgnoredGoFiles,
            ),
            (
                "// +build linux\n// +build windows\n\npackage p\n".into(),
                IgnoredGoFiles,
            ),
            (
                format!("// +build {}\n\npackage p\n", plus(&["windows"; 101])),
                IgnoredGoFiles,
            ),
            (
                format!("{}\npackage p\n", "// +build linux\n".repeat(1000)),
                GoFiles,
            ),
        ];
        let mismatches: Vec<_> = cases
            .iter()
            .filter(|(source, expected)| listed(source) != *expected)
            .map(|(source, expected)| (source, expected, listed(source)))
            .collect();
        assert!(mismatches.is_empty(), "{mismatches:#?}");

        // go/build reads these // +build lines with the tag `ignore`, or skips
        // them as too complex. Bifrost leaves their constraint unknown.
        let unknown: Vec<String> = vec![
            "// +build\n\npackage p\n".into(),
            "// +build !\n\npackage p\n".into(),
            "// +build !!linux\n\npackage p\n".into(),
            "// +build !windows-x\n\npackage p\n".into(),
            "// +build windows,,linux\n\npackage p\n".into(),
            "// +build \u{b2}\n\npackage p\n".into(),
            format!("// +build {}\n\npackage p\n", plus(&["windows"; 102])),
            format!(
                "// +build {}\n//+build windows\n\npackage p\n",
                plus(&["linux"; 102])
            ),
            // Parsing stops at the operator limit instead of building (and
            // recursively dropping) a 200,000-deep expression.
            format!(
                "// +build {}\n\npackage p\n",
                vec!["linux"; 200_000].join(",")
            ),
            format!("{}\npackage p\n", "// +build linux\n".repeat(1001)),
        ];
        let known: Vec<_> = unknown
            .iter()
            .filter(|source| listed(source) != InvalidGoFiles)
            .collect();
        assert!(known.is_empty(), "{known:#?}");
    }

    #[test]
    #[hardwon(
        "#23547: only `// +build` with one space was read, and every leading line comment counted, ignoring the header placement go/build requires"
    )]
    fn build_constraint_header_placement_matches_go_list() {
        use Listed::*;
        let cases: &[(&str, Listed)] = &[
            ("//+build windows\n\npackage p\n", IgnoredGoFiles),
            ("//\t+build windows\n\npackage p\n", IgnoredGoFiles),
            ("//\u{a0}+build windows\n\npackage p\n", IgnoredGoFiles),
            ("//   +build windows\n\npackage p\n", IgnoredGoFiles),
            ("// +buildx windows\n\npackage p\n", GoFiles),
            ("// +build windows\npackage p\n", GoFiles),
            ("// +build windows\r\n\r\npackage p\r\n", IgnoredGoFiles),
            ("// +build windows\r\npackage p\r\n", GoFiles),
            ("// +build windows\n \t \npackage p\n", IgnoredGoFiles),
            ("// +build windows\n\u{a0}\npackage p\n", IgnoredGoFiles),
            (
                "// +build windows\n\n// Package p.\npackage p\n",
                IgnoredGoFiles,
            ),
            ("// Package p.\n// +build windows\npackage p\n", GoFiles),
            (
                "// +build windows\n\n// +build linux\npackage p\n",
                IgnoredGoFiles,
            ),
            ("/* c */\n// +build windows\n\npackage p\n", GoFiles),
            ("// +build windows\n/* c */\n\npackage p\n", GoFiles),
            ("/* c */\n//go:build windows\n\npackage p\n", IgnoredGoFiles),
            ("/* c */ //go:build windows\n\npackage p\n", GoFiles),
            ("//go:build windows\npackage p\n", IgnoredGoFiles),
            ("\t//go:build windows\n\npackage p\n", IgnoredGoFiles),
            ("package p\n\n//go:build windows\n", GoFiles),
            ("\u{feff}//go:build windows\n\npackage p\n", IgnoredGoFiles),
            ("\u{feff}// +build windows\n\npackage p\n", IgnoredGoFiles),
            // Outside the header these lines are not read, so their malformed
            // terms do not matter.
            ("// +build\npackage p\n", GoFiles),
            ("// +build windows-x\npackage p\n", GoFiles),
        ];
        let mismatches: Vec<_> = cases
            .iter()
            .filter(|(source, expected)| listed(source) != *expected)
            .map(|(source, expected)| (source, expected, listed(source)))
            .collect();
        assert!(mismatches.is_empty(), "{mismatches:#?}");
    }
}
