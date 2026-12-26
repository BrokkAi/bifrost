use crate::analyzer::common::language_for_file;
use crate::analyzer::{Language, ProjectFile, Range};
use crate::path_utils::rel_path_string;
use crate::text_utils::{
    compute_line_starts, find_line_index_for_offset, identifier_bounds_at, identifier_char_at,
    identifier_char_before, is_identifier_char,
};
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub struct SourceLocationRequest {
    pub file: ProjectFile,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub start_byte: Option<usize>,
    pub end_byte: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedReferenceSite {
    pub path: String,
    pub text: String,
    pub range: Range,
    pub focus_start_byte: usize,
    pub focus_end_byte: usize,
}

/// `root` is the parsed root node of `source`, or `None` when the file did not
/// parse. It supplies the member-access chain around the selection, which the
/// byte scan in [`expand_reference_expression`] cannot see across an
/// optional-chaining operator (#1781).
pub fn resolve_reference_site(
    request: &SourceLocationRequest,
    source: &str,
    root: Option<Node<'_>>,
) -> Result<ResolvedReferenceSite, String> {
    let line_starts = compute_line_starts(source);
    resolve_reference_site_with_line_starts(request, source, &line_starts, root)
}

pub fn resolve_reference_site_with_line_starts(
    request: &SourceLocationRequest,
    source: &str,
    line_starts: &[usize],
    root: Option<Node<'_>>,
) -> Result<ResolvedReferenceSite, String> {
    let language = language_for_file(&request.file);
    // A Rust raw identifier (`r#type`) is one token whose `r#` escape prefix
    // is not made of ordinary identifier characters, so the generic
    // identifier token scanner below needs to special-case it (#1128) --
    // otherwise a `self.r#type` reference site is seen as the bare one-byte
    // token `r`, and a caller-supplied `[start, end)` spanning the whole
    // `r#type` text is rejected as "not a single reference token".
    let (selection_start, selection_end) = match (
        request.start_byte,
        request.end_byte,
        request.line,
        request.column,
    ) {
        (Some(start), Some(end), _, _) => {
            if start >= end || end > source.len() {
                return Err(format!(
                    "invalid byte range [{start}, {end}) for {} byte file",
                    source.len()
                ));
            }
            if !source.is_char_boundary(start) || !source.is_char_boundary(end) {
                return Err(format!(
                    "byte range [{start}, {end}) does not align to UTF-8 character boundaries"
                ));
            }
            if let Some(root) = root {
                parsed_leaf_bounds(root, start, end, language).ok_or_else(|| {
                    "byte range must identify a single reference token; use start_byte inside the token for qualified expressions"
                        .to_string()
                })?
            } else if let Some(token) = identifier_bounds_at(source, start, language) {
                if end > token.1 {
                    return Err(
                        "byte range must identify a single reference token; use start_byte inside the token for qualified expressions"
                            .to_string(),
                    );
                }
                token
            } else {
                (start, end)
            }
        }
        (Some(start), None, _, _) => {
            if start >= source.len() {
                return Err(format!(
                    "start_byte {start} is outside {} byte file",
                    source.len()
                ));
            }
            if !source.is_char_boundary(start) {
                return Err(format!(
                    "start_byte {start} does not align to a UTF-8 character boundary"
                ));
            }
            identifier_bounds_at(source, start, language)
                .ok_or_else(|| format!("no reference token at byte {start}"))?
        }
        (_, _, Some(line), column) => {
            if line == 0 || line > line_starts.len() {
                return Err(format!(
                    "line {line} is outside 1..={} for this file",
                    line_starts.len()
                ));
            }
            let line_start = line_starts[line - 1];
            let line_end = line_starts.get(line).copied().unwrap_or(source.len());
            let column = column.unwrap_or(1);
            if column == 0 {
                return Err("column must be 1-based".to_string());
            }
            let point =
                byte_offset_for_character_column(source, line_start, line_end, line, column)?;
            let point = if point >= source.len() {
                source.char_indices().next_back().map_or(0, |(i, _)| i)
            } else {
                point
            };
            identifier_bounds_at(source, point, language)
                .or_else(|| single_non_whitespace_character_at(source, point))
                .ok_or_else(|| format!("no reference token at line {line}, column {column}"))?
        }
        _ => return Err("provide either start_byte or line/column".to_string()),
    };

    // A JavaScript/TypeScript spread or rest marker is punctuation owned by
    // the surrounding syntax, not part of the reference operand. The byte
    // walk cannot distinguish `...name` from three ordinary member dots, so
    // use the parsed operand bounds as its expansion boundary when that role
    // is available. Without this, the walk absorbs the spread dots before
    // the language resolver sees the reference.
    let operand_bounds = root
        .and_then(|root| semantic_operand_bounds(root, selection_start, selection_end, language));
    let (scanned_start, scanned_end) = match operand_bounds {
        Some((operand_start, operand_end)) => expand_reference_expression_bounded(
            source,
            selection_start,
            selection_end,
            language,
            operand_start,
            operand_end,
        ),
        None => expand_reference_expression(source, selection_start, selection_end, language),
    };
    if scanned_start >= scanned_end {
        return Err("reference selection is empty".to_string());
    }
    if !source.is_char_boundary(scanned_start) || !source.is_char_boundary(scanned_end) {
        return Err("reference selection does not align to UTF-8 character boundaries".to_string());
    }
    // The parsed chain replaces the scan only when it covers what the scan
    // found, so the scan's `::` paths and trailing separators are never
    // narrowed by a member-access node that stops earlier.
    let chain = root
        .and_then(|root| {
            member_access_chain(root, source, selection_start, selection_end, language)
        })
        .filter(|chain| chain.start <= scanned_start && chain.end >= scanned_end);
    let (start, end, text) = match chain {
        Some(chain) => (chain.start, chain.end, chain.text),
        None => (
            scanned_start,
            scanned_end,
            source[scanned_start..scanned_end].trim().to_string(),
        ),
    };
    if text.is_empty() {
        return Err("reference selection is blank".to_string());
    }
    let start_line = find_line_index_for_offset(line_starts, start) + 1;
    let end_line = find_line_index_for_offset(line_starts, end.saturating_sub(1)) + 1;
    Ok(ResolvedReferenceSite {
        path: rel_path_string(&request.file),
        text,
        range: Range {
            start_byte: start,
            end_byte: end,
            start_line,
            end_line,
        },
        focus_start_byte: selection_start,
        focus_end_byte: selection_end,
    })
}

/// Return the complete parsed token that contains `[start, end)`.
///
/// The character scanner used when parsing is unavailable recognizes Unicode
/// identifier characters but not language-specific symbolic names. A parsed
/// leaf is the authoritative token boundary for those. Requiring one real leaf
/// also keeps a range that crosses two adjacent tokens fail-closed.
fn parsed_leaf_bounds(
    root: Node<'_>,
    start: usize,
    end: usize,
    language: Language,
) -> Option<(usize, usize)> {
    let node = root.descendant_for_byte_range(start, end)?;
    let exact_cpp_destructor = language == Language::Cpp
        && node.kind() == "destructor_name"
        && node.start_byte() == start
        && node.end_byte() == end;
    ((node.child_count() == 0 || exact_cpp_destructor)
        && !node.is_error()
        && !node.is_missing()
        && !node.is_extra()
        && node.start_byte() < node.end_byte()
        && node.start_byte() <= start
        && node.end_byte() >= end)
        .then(|| (node.start_byte(), node.end_byte()))
}

fn single_non_whitespace_character_at(source: &str, byte: usize) -> Option<(usize, usize)> {
    let character = source.get(byte..)?.chars().next()?;
    (!character.is_whitespace()).then_some((byte, byte + character.len_utf8()))
}

pub fn byte_offset_for_character_column(
    source: &str,
    line_start: usize,
    line_end: usize,
    line_number: usize,
    column: usize,
) -> Result<usize, String> {
    let line = source
        .get(line_start..line_end)
        .ok_or_else(|| format!("line {line_number} is outside valid UTF-8 boundaries"))?;
    let character_offset = column - 1;
    if character_offset == 0 {
        return Ok(line_start);
    }
    if let Some((byte_offset, _)) = line.char_indices().nth(character_offset) {
        return Ok(line_start + byte_offset);
    }
    if character_offset == line.chars().count() {
        return Ok(line_end);
    }
    Err(format!("column {column} is outside line {line_number}"))
}

pub fn reference_target_match_offsets<'a>(
    source: &'a str,
    target: &'a str,
    language: Language,
) -> impl Iterator<Item = usize> + 'a {
    let raw_identifier_aware = language == Language::Rust;
    // A target that is itself a raw identifier (`r#type`) is not made of
    // ordinary identifier characters (the `#` fails `is_ident_char`), but it is
    // still exactly one reference token in Rust source, so it must take the
    // same strict token-boundary check below as any other identifier target
    // rather than falling back to unchecked substring matching (#1128).
    let target_is_identifier = target.chars().all(|c| is_identifier_char(c, language))
        || (raw_identifier_aware
            && target.strip_prefix("r#").is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| is_identifier_char(c, language))
            }));
    // Only the characters next to a match decide whether it is a whole token,
    // so a short target repeated inside a long identifier run is rejected
    // without rescanning the run for every match. These are the same rules
    // [`identifier_bounds_at`] apply.
    let bytes = source.as_bytes();
    source
        .match_indices(target)
        .filter(move |&(offset, _)| {
            if !target_is_identifier {
                return true;
            }
            let end = offset + target.len();
            let escaped_tail = raw_identifier_aware
                && offset >= 2
                && &bytes[offset - 2..offset] == b"r#"
                && identifier_char_before(source, offset - 2, language).is_none();
            let bare_raw_prefix = raw_identifier_aware
                && target == "r"
                && bytes.get(end) == Some(&b'#')
                && identifier_char_at(source, end + 1, language).is_some();
            !target.is_empty()
                && identifier_char_before(source, offset, language).is_none()
                && identifier_char_at(source, end, language).is_none()
                && !escaped_tail
                && !bare_raw_prefix
        })
        .map(|(offset, _)| offset)
}

fn expand_reference_expression(
    source: &str,
    start: usize,
    end: usize,
    language: Language,
) -> (usize, usize) {
    expand_reference_expression_bounded(source, start, end, language, 0, source.len())
}

/// Whether `::` joins a qualifier to a name in `language`.
///
/// Elsewhere two adjacent colons separate operands: a Python slice with no
/// stop (`xs[lo::len(xs)]`) or the Scala list operator (`head::tail`).
fn double_colon_joins_reference(language: Language) -> bool {
    match language {
        Language::Cpp
        | Language::CSharp
        | Language::Java
        | Language::Kotlin
        | Language::Php
        | Language::Ruby
        | Language::Rust => true,
        Language::Go
        | Language::JavaScript
        | Language::None
        | Language::Python
        | Language::Scala
        | Language::TypeScript => false,
    }
}

fn expand_reference_expression_bounded(
    source: &str,
    start: usize,
    end: usize,
    language: Language,
    lower_bound: usize,
    upper_bound: usize,
) -> (usize, usize) {
    let double_colon_joins = double_colon_joins_reference(language);
    let bytes = source.as_bytes();
    let mut left = start;
    let mut right = end;
    loop {
        if double_colon_joins && left >= lower_bound + 2 && &bytes[left - 2..left] == b"::" {
            left -= 2;
            while left > lower_bound {
                let Some(len) = identifier_char_before(source, left, language) else {
                    break;
                };
                if left - len < lower_bound {
                    break;
                }
                left -= len;
            }
            continue;
        }
        if left > lower_bound && bytes[left - 1] == b'.' && (left < 2 || bytes[left - 2] != b'.') {
            left -= 1;
            while left > lower_bound {
                let Some(len) = identifier_char_before(source, left, language) else {
                    break;
                };
                if left - len < lower_bound {
                    break;
                }
                left -= len;
            }
            continue;
        }
        break;
    }
    loop {
        if double_colon_joins
            && right + 2 < upper_bound
            && &bytes[right..right + 2] == b"::"
            && (identifier_char_at(&source[..upper_bound], right + 2, language).is_some()
                || matches!(bytes[right + 2], b'{' | b'*'))
        {
            right += 2;
            while right < upper_bound {
                let Some(len) = identifier_char_at(&source[..upper_bound], right, language) else {
                    break;
                };
                right += len;
            }
            continue;
        }
        // A single `.` continues a member chain; a `..` run is a range or
        // variadic operator owned by the surrounding syntax, so `Self::X..`
        // ends the reference at `Self::X` (#3390).
        if right < upper_bound && bytes[right] == b'.' && bytes.get(right + 1) != Some(&b'.') {
            right += 1;
            while right < upper_bound {
                let Some(len) = identifier_char_at(&source[..upper_bound], right, language) else {
                    break;
                };
                right += len;
            }
            continue;
        }
        break;
    }
    (left, right)
}

/// Return the parsed semantic operand surrounding a JS/TS spread or rest
/// reference. The operand is the one named child of the role node; the
/// punctuation belongs to the role's parent syntax and must not widen a
/// reference site. `None` deliberately leaves the byte scanner unchanged when
/// parsing is unavailable or the focus is outside such a role.
fn semantic_operand_bounds(
    root: Node<'_>,
    start: usize,
    end: usize,
    language: Language,
) -> Option<(usize, usize)> {
    if !matches!(language, Language::JavaScript | Language::TypeScript) {
        return None;
    }
    let mut current = smallest_named_node_covering(root, start, end)?;
    loop {
        if matches!(current.kind(), "spread_element" | "rest_pattern") {
            let mut cursor = current.walk();
            let mut operands = current
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra() && !child.is_error() && !child.is_missing());
            let operand = operands.next()?;
            if operands.next().is_some() {
                return None;
            }
            if operand.start_byte() <= start && end <= operand.end_byte() {
                return Some((operand.start_byte(), operand.end_byte()));
            }
        }
        current = current.parent()?;
    }
}

/// One `receiver.member` step of a dotted member-access chain.
struct MemberAccess<'tree> {
    receiver: Node<'tree>,
    member: Node<'tree>,
}

/// The dotted member-access chain that covers `[start, end)`.
struct MemberAccessChain {
    start: usize,
    end: usize,
    text: String,
}

/// The receiver and member of a dot-separated member access, or `None` when
/// `node` is not one in `language`.
///
/// Only a grammar that spells an optional-chaining member access needs an
/// entry here. [`expand_reference_expression`] already spans a plain `a.b.c`
/// chain, and it truncates exactly the chains whose operator carries a `?`,
/// because `?` is not an identifier character (#1781). A grammar whose member
/// operator is not `.` at all -- PHP's `->`, C++'s `->` -- is deliberately
/// absent: an entry for it would widen every member site of that language
/// rather than repair the optional ones.
fn member_access_parts<'tree>(
    node: Node<'tree>,
    language: Language,
) -> Option<MemberAccess<'tree>> {
    match (language, node.kind()) {
        // `a.b` and `a?.b`; the `?.` is an `optional_chain` child between the
        // `object` and `property` fields.
        (Language::JavaScript | Language::TypeScript, "member_expression") => Some(MemberAccess {
            receiver: node.child_by_field_name("object")?,
            member: node.child_by_field_name("property")?,
        }),
        (Language::CSharp, "member_access_expression") => Some(MemberAccess {
            receiver: node.child_by_field_name("expression")?,
            member: node.child_by_field_name("name")?,
        }),
        // C# spells `a?.b` as a conditional access whose member lives in a
        // separate `member_binding_expression`.
        (Language::CSharp, "conditional_access_expression") => {
            let receiver = node.child_by_field_name("condition")?;
            let mut cursor = node.walk();
            let binding = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "member_binding_expression")?;
            Some(MemberAccess {
                receiver,
                member: binding.child_by_field_name("name")?,
            })
        }
        // Kotlin spells both `a.b` and `a?.b` as a navigation expression whose
        // member lives in a `navigation_suffix`.
        (Language::Kotlin, "navigation_expression") => {
            let mut cursor = node.walk();
            let receiver = node
                .named_children(&mut cursor)
                .find(|child| child.kind() != "navigation_suffix")?;
            let mut cursor = node.walk();
            let suffix = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "navigation_suffix")?;
            let mut cursor = suffix.walk();
            Some(MemberAccess {
                receiver,
                member: suffix.named_children(&mut cursor).next()?,
            })
        }
        _ => None,
    }
}

/// Whether `node` only wraps the member half of a member access, so the ascent
/// in [`member_access_chain`] must pass through it to reach the access itself.
fn is_member_access_wrapper(node: Node<'_>, language: Language) -> bool {
    matches!(
        (language, node.kind()),
        (Language::CSharp, "member_binding_expression") | (Language::Kotlin, "navigation_suffix")
    )
}

/// The text of `node` when it is a single reference name such as `box`, `text`
/// or `this`. A node with named children is a compound expression -- a call, a
/// subscript, a construction -- and a chain that reaches one is not a plain
/// dotted path.
pub fn simple_reference_name<'source>(
    node: Node<'_>,
    source: &'source str,
    language: Language,
) -> Option<&'source str> {
    if node.named_child_count() != 0 {
        return None;
    }
    let text = source.get(node.start_byte()..node.end_byte())?;
    (!text.is_empty() && text.chars().all(|c| is_identifier_char(c, language))).then_some(text)
}

/// The dotted member-access chain around `[start, end)`, read from the tree.
///
/// The chain text is rebuilt from the member names instead of sliced out of the
/// source, so `al.box?.text` reports `al.box.text`: every consumer separates
/// the qualifier from the member by splitting the site text on `.`, and an
/// embedded `?` would hand them the qualifier `box?`.
///
/// `None` means the selection is not part of a plain dotted chain -- either the
/// language has no entry in [`member_access_parts`], or some link of the chain
/// is a call, a subscript or another compound expression that a dotted text
/// cannot name. The caller then keeps the byte-scanned bounds.
fn member_access_chain(
    root: Node<'_>,
    source: &str,
    start: usize,
    end: usize,
    language: Language,
) -> Option<MemberAccessChain> {
    let mut current = smallest_named_node_covering(root, start, end)?;
    if language == Language::CSharp {
        let mut candidate = current;
        while let Some(parent) = candidate.parent() {
            let covers_selection = parent.start_byte() <= start && end <= parent.end_byte();
            if !covers_selection {
                break;
            }
            if parent.kind() == "element_access_expression" {
                let subscript = parent.child_by_field_name("subscript");
                if !subscript.is_some_and(|subscript| {
                    subscript.start_byte() <= start && end <= subscript.end_byte()
                }) {
                    break;
                }
                return Some(MemberAccessChain {
                    start: parent.start_byte(),
                    end: parent.end_byte(),
                    text: source
                        .get(parent.start_byte()..parent.end_byte())
                        .unwrap_or_default()
                        .to_owned(),
                });
            }
            if matches!(
                parent.kind(),
                "member_access_expression"
                    | "conditional_access_expression"
                    | "member_binding_expression"
                    | "string_literal"
                    | "character_literal"
                    | "bracketed_argument_list"
                    | "argument"
            ) {
                candidate = parent;
            } else {
                break;
            }
        }
    }
    while let Some(parent) = current.parent() {
        if is_member_access_wrapper(parent, language) {
            current = parent;
            continue;
        }
        let Some(access) = member_access_parts(parent, language) else {
            break;
        };
        // The selection, not `current`, decides: a wrapper the ascent stepped
        // through spans its own operator (C# `.Text`) and so is wider than the
        // member name it holds.
        let covers_selection =
            |side: Node<'_>| side.start_byte() <= start && end <= side.end_byte();
        if !covers_selection(access.receiver) && !covers_selection(access.member) {
            break;
        }
        current = parent;
    }

    let chain = current;
    let mut names = Vec::new();
    loop {
        match member_access_parts(current, language) {
            Some(access) => {
                names.push(simple_reference_name(access.member, source, language)?);
                current = access.receiver;
            }
            None => {
                names.push(simple_reference_name(current, source, language)?);
                break;
            }
        }
    }
    if names.len() < 2 {
        return None;
    }
    names.reverse();
    Some(MemberAccessChain {
        start: chain.start_byte(),
        end: chain.end_byte(),
        text: names.join("."),
    })
}

pub fn node_range(node: Node<'_>) -> Range {
    Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row,
        end_line: node.end_position().row,
    }
}

/// The innermost named node whose span contains `start..end`.
///
/// Tree-sitter named siblings never overlap, so at most one child of any node can contain
/// the span: the containing nodes form a chain from the root, and descending through the
/// single containing child at each level reaches the smallest of them.
pub fn smallest_named_node_covering<'tree>(
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    smallest_named_node_covering_with_scope(node, start, end, || true)
}

/// The innermost named node covering `start..end`, stopping when `scope_step` returns false.
///
/// The callback runs once before checking the starting node and once before each named child
/// inspected. This lets callers preserve traversal budgets while sharing the tree walk.
pub fn smallest_named_node_covering_with_scope<'tree>(
    mut node: Node<'tree>,
    start: usize,
    end: usize,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Node<'tree>> {
    if !scope_step() || node.end_byte() < end || node.start_byte() > start {
        return None;
    }
    loop {
        let mut cursor = node.walk();
        let mut containing_child = None;
        for child in node.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            if child.start_byte() <= start && child.end_byte() >= end {
                containing_child = Some(child);
                break;
            }
        }
        match containing_child {
            Some(child) => node = child,
            None => return Some(node),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::expand_reference_expression;
    use crate::analyzer::Language;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#18032: reference sites truncated non-ASCII identifiers at the first non-ASCII byte"
    )]
    fn unicode_reference_site_boundaries() {
        use super::{
            SourceLocationRequest, reference_target_match_offsets, resolve_reference_site,
        };
        use crate::analyzer::ProjectFile;
        let root = std::env::current_dir().expect("absolute root");
        for (file, source, cursor, expected) in [
            ("a.rs", "self.café()", 7, "self.café"),
            ("a.rs", "r#café", 0, "r#café"),
            ("a.rs", "r#café", 5, "r#café"),
            ("a.rs", "módulo::función", 0, "módulo::función"),
            ("a.rs", "módulo::función", 9, "módulo::función"),
            ("a.rs", "Mod::élan", 0, "Mod::élan"),
            ("a.rs", "cafe\u{301}", 4, "cafe\u{301}"),
            ("a.js", "$café.prop", 1, "$café.prop"),
        ] {
            let req = SourceLocationRequest {
                file: ProjectFile::new(&root, file),
                line: None,
                column: None,
                start_byte: Some(cursor),
                end_byte: None,
            };
            assert_eq!(
                resolve_reference_site(&req, source, None).unwrap().text,
                expected,
                "{source} at {cursor}"
            );
        }
        for (source, column, expected) in [("self.café()", 8, "self.café"), ("café", 5, "café")]
        {
            let req = SourceLocationRequest {
                file: ProjectFile::new(&root, "a.rs"),
                line: Some(1),
                column: Some(column),
                start_byte: None,
                end_byte: None,
            };
            assert_eq!(
                resolve_reference_site(&req, source, None).unwrap().text,
                expected
            );
        }
        assert_eq!(
            reference_target_match_offsets("cafés café", "café", Language::Rust)
                .collect::<Vec<_>>(),
            vec![7]
        );
        assert_eq!(
            reference_target_match_offsets("left\u{2118}right", "right", Language::Scala)
                .collect::<Vec<_>>(),
            vec![7]
        );
        for (source, target, expected) in [
            ("r#type type", "type", vec![7]),
            ("r#type", "r", vec![]),
            ("x r#type", "r#type", vec![2]),
            ("\u{56de}\u{56de}\u{56de} \u{56de}", "\u{56de}", vec![10]),
        ] {
            assert_eq!(
                reference_target_match_offsets(source, target, Language::Rust).collect::<Vec<_>>(),
                expected,
                "{source} / {target}"
            );
        }
        assert_eq!(
            super::identifier_bounds_at("cafér#foo", 7, Language::Rust),
            Some((7, 10))
        );
    }

    #[test]
    #[hardwon(
        "02103ddf427e: Unicode text made separator probing risk slicing at a non-character boundary"
    )]
    fn expand_reference_expression_keeps_ascii_separator_checks_byte_pure() {
        let source = "回.helper";
        let start = source.find("helper").expect("target");
        let end = start + "helper".len();

        assert_eq!(
            expand_reference_expression(source, start, end, Language::Java),
            (0, end)
        );

        let source = "✓.helper";
        let start = source.find("helper").expect("target");
        let end = start + "helper".len();
        assert_eq!(
            expand_reference_expression(source, start, end, Language::Java),
            (start - 1, end)
        );

        let source = "helper:回";
        let start = source.find("helper").expect("target");
        let end = start + "helper".len();

        assert_eq!(
            expand_reference_expression(source, start, end, Language::Java),
            (start, end)
        );
    }

    #[test]
    #[hardwon("#1276: JavaScript dollar-rooted properties resolved to unrelated receivers")]
    fn javascript_reference_expression_preserves_dollar_identifier_root() {
        let source = "$scope.count";
        let start = source.find("count").expect("property");
        let end = start + "count".len();

        assert_eq!(
            expand_reference_expression(source, start, end, Language::JavaScript),
            (0, source.len())
        );
    }

    #[test]
    fn expand_reference_expression_does_not_absorb_rust_turbofish_separator() {
        let source = "leaf::<Item>()";
        let start = source.find("leaf").expect("free function");
        let end = start + "leaf".len();

        assert_eq!(
            expand_reference_expression(source, start, end, Language::Rust),
            (start, end)
        );

        let source = "Type::make::<Item>()";
        let start = source.find("make").expect("associated function");
        let end = start + "make".len();

        assert_eq!(
            &source[{
                let (start, end) = expand_reference_expression(source, start, end, Language::Rust);
                start..end
            }],
            "Type::make"
        );
    }

    #[test]
    fn expand_reference_expression_retains_grouped_and_glob_path_separators() {
        for source in ["workflow::{job}", "workflow::*"] {
            let start = source.find("workflow").expect("path prefix");
            let end = start + "workflow".len();
            let (expanded_start, expanded_end) =
                expand_reference_expression(source, start, end, Language::Rust);
            assert_eq!(&source[expanded_start..expanded_end], "workflow::");
        }
    }
}
