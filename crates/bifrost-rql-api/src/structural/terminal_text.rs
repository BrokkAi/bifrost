//! Escaping of free text for one-line terminal and MCP text output.

/// Whether a character is a Unicode bidirectional control character.
pub const fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Append `ch` with control and bidirectional characters escaped. A line
/// break is escaped unless `preserve_newlines`.
pub fn push_terminal_safe_char(sanitized: &mut String, ch: char, preserve_newlines: bool) {
    match ch {
        '\n' if preserve_newlines => sanitized.push('\n'),
        '\n' => sanitized.push_str("\\n"),
        '\r' => sanitized.push_str("\\r"),
        '\t' => sanitized.push_str("\\t"),
        '\u{1b}' => sanitized.push_str("\\x1b"),
        '\u{07}' => sanitized.push_str("\\x07"),
        // Unicode line and paragraph separators break a line in many viewers
        // without being control characters.
        '\u{2028}' | '\u{2029}' => {
            sanitized.push_str(&format!("\\u{{{:x}}}", ch as u32));
        }
        ch if ch.is_control() || is_bidi_control(ch) => {
            sanitized.push_str(&format!("\\u{{{:x}}}", ch as u32));
        }
        ch => sanitized.push(ch),
    }
}

/// `text` on one line, with every line break, control and bidirectional
/// character escaped.
pub fn escape_single_line(text: &str) -> String {
    let mut sanitized = String::with_capacity(text.len());
    for ch in text.chars() {
        push_terminal_safe_char(&mut sanitized, ch, false);
    }
    sanitized
}
