//! Shared transactional output for bounded IR renderers and diagnostic prose.

use std::fmt;
use std::fmt::Write as _;

const QUOTED_CHUNK_BYTES: usize = 1_024;

#[derive(Debug, Clone, Copy)]
pub enum TruncationStyle {
    Positional,
    ReasonAttribute,
}

/// A line-oriented formatter that preserves balanced forms under truncation.
///
/// Each line is written transactionally. If formatting would exceed the byte
/// limit, the partial line is rolled back and [`Self::finish`] emits a bounded
/// truncation marker followed by every required closing parenthesis.
pub struct BalancedWriter {
    output: String,
    max_output_bytes: usize,
    truncation_reserve: usize,
    truncation_style: TruncationStyle,
    open_forms: usize,
    truncated: Option<&'static str>,
}

/// A transactional formatter over one output row.
struct CapacityWriter<'a> {
    output: &'a mut String,
    max_len: usize,
    rejected: bool,
}

impl fmt::Write for CapacityWriter<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.output.len().saturating_add(value.len()) > self.max_len {
            self.rejected = true;
            return Err(fmt::Error);
        }
        self.output.push_str(value);
        Ok(())
    }
}

/// The policy diagnostic prose limit, shared with diagnostic producers.
pub const MAX_DIAGNOSTIC_MESSAGE_BYTES: usize = 4_096;

/// One union leaf and one policy merge can annotate the same diagnostic.
pub const MAX_SKIPPED_ANNOTATIONS: usize = 2;
const MAX_USIZE_DIGITS: usize = (usize::BITS as usize * 30_103 / 100_000) + 1;
const SKIPPED_SUFFIX_MAX: usize = "; skipped ".len() + MAX_USIZE_DIGITS + " units".len();
const SEMANTIC_SUFFIX_MAX: usize =
    "; resident_refusals=".len() + 20 + " effective_capacity=".len() + 20;
/// Space for either supported sequence of budget annotations.
pub const BUDGET_ANNOTATION_RESERVE: usize =
    if SEMANTIC_SUFFIX_MAX > MAX_SKIPPED_ANNOTATIONS * SKIPPED_SUFFIX_MAX {
        SEMANTIC_SUFFIX_MAX
    } else {
        MAX_SKIPPED_ANNOTATIONS * SKIPPED_SUFFIX_MAX
    };

/// Immutable diagnostic prose bounded by [`MAX_DIAGNOSTIC_MESSAGE_BYTES`].
///
/// Collections must use `bounded_diagnostic_items*`. Formatting and
/// `bounded_prose!` are for scalar interpolation; overflow is a backstop.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct BoundedProse(String);

impl BoundedProse {
    pub fn fixed(text: &'static str) -> Self {
        assert!(text.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        Self(text.to_owned())
    }

    /// Formats once, preserving fitting text and digesting all overflow bytes.
    pub fn format(args: fmt::Arguments<'_>) -> Self {
        Self::format_reserving(0, args)
    }

    /// Formats a base with room for a known bounded suffix.
    pub fn format_reserving(reserve: usize, args: fmt::Arguments<'_>) -> Self {
        let limit = MAX_DIAGNOSTIC_MESSAGE_BYTES
            .checked_sub(reserve)
            .expect("reserve exceeds message limit");
        assert!(limit >= 73);
        let mut output = String::new();
        let mut hasher = crate::analyzer::canonical_hash::Sha256::default();
        crate::analyzer::canonical_hash::write_length_prefixed(
            &mut hasher,
            b"bifrost-diagnostic-message:v1",
        );
        let mut writer = ContextPrefixDigest {
            output: &mut output,
            max_len: limit,
            prefix_closed: false,
            total_bytes: 0,
            hasher,
        };
        fmt::write(&mut writer, args).expect("diagnostic formatting");
        let ContextPrefixDigest {
            output,
            total_bytes,
            hasher,
            ..
        } = writer;
        if total_bytes > limit as u64 {
            crate::profile_count!("diagnostic.message_overflow", 1);
            // The marker with u64::MAX is shorter than this reserve.
            const RESERVE: usize = 73;
            output.truncate(output.floor_char_boundary(limit - RESERVE));
            let digest = crate::analyzer::canonical_hash::finish_sha256(hasher);
            write!(output, "... (message_bytes={total_bytes}, message_digest=")
                .expect("string formatting");
            for byte in &digest[..8] {
                write!(output, "{byte:02x}").expect("string formatting");
            }
            output.push(')');
        }
        assert!(output.len() <= limit);
        Self(std::mem::take(output))
    }

    /// Consumes a base whose construction reserved room for this suffix.
    /// If the base was cut, its marker still describes the base and the
    /// reserved suffix is kept whole. Missing reservations are counted and
    /// handled by the ordinary overflow backstop.
    pub fn with_reserved_suffix(self, suffix: fmt::Arguments<'_>) -> Self {
        let suffix = fmt::format(suffix);
        if self.len().saturating_add(suffix.len()) <= MAX_DIAGNOSTIC_MESSAGE_BYTES {
            let mut value = self.0;
            value.push_str(&suffix);
            assert!(value.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
            Self(value)
        } else {
            crate::profile_count!("bounded_prose.unreserved_suffix", 1);
            Self::format(format_args!("{}{suffix}", self.0))
        }
    }

    /// Take a UTF-8 prefix of this bounded value.
    pub fn prefix(&self, end: usize) -> Self {
        let value = self.0[..end].to_owned();
        assert!(value.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Allocated bytes for memory accounting.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl PartialEq<str> for BoundedProse {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<&str> for BoundedProse {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl std::ops::Deref for BoundedProse {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl AsRef<str> for BoundedProse {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}
impl fmt::Display for BoundedProse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}
impl fmt::Debug for BoundedProse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}
impl<'de> serde::Deserialize<'de> for BoundedProse {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        if value.len() > MAX_DIAGNOSTIC_MESSAGE_BYTES {
            return Err(serde::de::Error::custom(
                "diagnostic message exceeds byte limit",
            ));
        }
        Ok(Self(value))
    }
}
impl schemars::JsonSchema for BoundedProse {
    fn inline_schema() -> bool {
        <String as schemars::JsonSchema>::inline_schema()
    }
    fn schema_name() -> std::borrow::Cow<'static, str> {
        <String as schemars::JsonSchema>::schema_name()
    }
    fn schema_id() -> std::borrow::Cow<'static, str> {
        <String as schemars::JsonSchema>::schema_id()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <String as schemars::JsonSchema>::json_schema(generator)
    }
}

#[macro_export]
macro_rules! bounded_prose {
    ($($arg:tt)*) => { $crate::bounded_output::BoundedProse::format(format_args!($($arg)*)) };
}

/// Bytes the fallback context may occupy, including a truncation marker.
const MAX_DIAGNOSTIC_CONTEXT_BYTES: usize = 768;

/// Room after a truncated context prefix for its marker:
/// `... (context_bytes=<u64>, context_digest=<16 hex>)` is at most 73 bytes.
const CONTEXT_TRUNCATION_MARKER_RESERVE: usize = 80;

/// Retains the longest whole-character prefix of a context that fits in
/// `max_prefix` bytes while digesting every byte, so contexts that differ only
/// past the prefix (an overlong path, a long symbol) stay distinct.
struct ContextPrefixDigest<'a> {
    output: &'a mut String,
    max_len: usize,
    prefix_closed: bool,
    total_bytes: u64,
    hasher: crate::analyzer::canonical_hash::Sha256,
}

impl fmt::Write for ContextPrefixDigest<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        use crate::analyzer::canonical_hash::Digest as _;
        self.hasher.update(value.as_bytes());
        self.total_bytes += u64::try_from(value.len()).expect("usize fits u64");
        if !self.prefix_closed {
            let room = self.max_len.saturating_sub(self.output.len());
            let end = value.floor_char_boundary(room);
            self.output.push_str(&value[..end]);
            self.prefix_closed = end < value.len();
        }
        Ok(())
    }
}

/// Write a context that exceeds [`MAX_DIAGNOSTIC_CONTEXT_BYTES`] as a bounded
/// prefix plus its exact byte length and a digest of the whole context.
fn write_truncated_context(output: &mut String, context: fmt::Arguments<'_>) {
    let context_start = output.len();
    let mut hasher = crate::analyzer::canonical_hash::Sha256::default();
    crate::analyzer::canonical_hash::write_length_prefixed(
        &mut hasher,
        b"bifrost-diagnostic-context:v1",
    );
    let mut writer = ContextPrefixDigest {
        output,
        max_len: context_start + MAX_DIAGNOSTIC_CONTEXT_BYTES - CONTEXT_TRUNCATION_MARKER_RESERVE,
        prefix_closed: false,
        total_bytes: 0,
        hasher,
    };
    fmt::write(&mut writer, context).expect("context formatting");
    let ContextPrefixDigest {
        output,
        total_bytes,
        hasher,
        ..
    } = writer;
    let digest = crate::analyzer::canonical_hash::finish_sha256(hasher);
    write_context_marker(output, total_bytes, &digest).expect("string formatting");
    debug_assert!(output.len() - context_start <= MAX_DIAGNOSTIC_CONTEXT_BYTES);
}

fn write_context_marker(
    output: &mut impl fmt::Write,
    total_bytes: u64,
    digest: &[u8],
) -> fmt::Result {
    write!(output, "... (context_bytes={total_bytes}, context_digest=")?;
    for byte in &digest[..8] {
        write!(output, "{byte:02x}")?;
    }
    output.write_char(')')
}

/// Bound a diagnostic context to [`MAX_DIAGNOSTIC_CONTEXT_BYTES`].
///
/// A fitting context is returned exactly. An overlong context keeps the
/// longest whole-character prefix that leaves room for the marker and records
/// the exact original byte length and a digest of every byte, so two contexts
/// that differ only past the prefix stay distinct.
pub fn bounded_diagnostic_context(context: fmt::Arguments<'_>) -> BoundedProse {
    let mut output = String::new();
    let complete = {
        let mut writer = CapacityWriter {
            output: &mut output,
            max_len: MAX_DIAGNOSTIC_CONTEXT_BYTES,
            rejected: false,
        };
        fmt::write(&mut writer, context).is_ok() && !writer.rejected
    };
    if complete {
        assert!(output.len() <= MAX_DIAGNOSTIC_CONTEXT_BYTES);
        return BoundedProse(output);
    }
    output.clear();
    write_truncated_context(&mut output, context);
    assert!(output.len() <= MAX_DIAGNOSTIC_CONTEXT_BYTES);
    BoundedProse(output)
}

/// Write bounded single-line text, retaining the length and digest of the original.
pub fn write_bounded_single_line(
    output: &mut impl fmt::Write,
    text: &str,
    max_bytes: usize,
) -> fmt::Result {
    use crate::analyzer::canonical_hash::Digest as _;
    // Unicode line and paragraph separators are not `is_control`, but they
    // still break lines in renderers that honor them.
    fn escapes(c: char) -> bool {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
    }
    fn escaped_len(c: char) -> usize {
        if escapes(c) {
            c.escape_debug().map(char::len_utf8).sum()
        } else {
            c.len_utf8()
        }
    }
    let truncated = text.chars().map(escaped_len).sum::<usize>() > max_bytes;
    let limit = if truncated {
        max_bytes.saturating_sub(CONTEXT_TRUNCATION_MARKER_RESERVE)
    } else {
        max_bytes
    };
    let mut written = 0;
    for c in text.chars() {
        let len = escaped_len(c);
        if written + len > limit {
            break;
        }
        if escapes(c) {
            for escaped in c.escape_debug() {
                output.write_char(escaped)?;
            }
        } else {
            output.write_char(c)?;
        }
        written += len;
    }
    if truncated {
        let mut hasher = crate::analyzer::canonical_hash::Sha256::default();
        crate::analyzer::canonical_hash::write_length_prefixed(
            &mut hasher,
            b"bifrost-diagnostic-context:v1",
        );
        hasher.update(text.as_bytes());
        let digest = crate::analyzer::canonical_hash::finish_sha256(hasher);
        write_context_marker(
            output,
            u64::try_from(text.len()).expect("usize fits u64"),
            &digest,
        )?;
    }
    Ok(())
}

/// Preserve a complete diagnostic when it fits; otherwise retain whole items
/// with exact total/omitted counts. Formatting is transactional, including
/// Debug implementations that write an item in multiple fragments. A context
/// that cannot fit keeps its leading bytes (put reason labels and identities
/// first) followed by its exact length and a digest of the whole context, so
/// distinct contexts never collapse into one diagnostic.
pub fn bounded_diagnostic_items<I>(
    original: fmt::Arguments<'_>,
    context: fmt::Arguments<'_>,
    items: I,
) -> BoundedProse
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: fmt::Debug,
{
    bounded_diagnostic_items_with_summary(original, "", context, items)
}

/// Like `bounded_diagnostic_items`, reserving space for a bounded suffix.
pub fn bounded_diagnostic_items_reserving<I>(
    reserve: usize,
    original: fmt::Arguments<'_>,
    context: fmt::Arguments<'_>,
    items: I,
) -> BoundedProse
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: fmt::Debug,
{
    bounded_diagnostic_items_with_summary_reserving(reserve, original, "", context, items)
}

/// Like [`bounded_diagnostic_items`], but an overflow preserves a compact typed
/// summary before context and detail items. The summary must contain only a
/// finite vocabulary, not user-controlled details. Its allowance leaves room
/// for context and exact omission metadata inside the existing prose bound.
pub fn bounded_diagnostic_items_with_summary<I>(
    original: fmt::Arguments<'_>,
    summary: &str,
    context: fmt::Arguments<'_>,
    items: I,
) -> BoundedProse
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: fmt::Debug,
{
    bounded_diagnostic_items_with_summary_reserving(0, original, summary, context, items)
}

/// Like `bounded_diagnostic_items_with_summary`, with room for a suffix.
pub fn bounded_diagnostic_items_with_summary_reserving<I>(
    reserve: usize,
    original: fmt::Arguments<'_>,
    summary: &str,
    context: fmt::Arguments<'_>,
    items: I,
) -> BoundedProse
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: fmt::Debug,
{
    let limit = MAX_DIAGNOSTIC_MESSAGE_BYTES
        .checked_sub(reserve)
        .expect("reserve exceeds message limit");
    assert!(
        summary.len() <= 3_072,
        "diagnostic summary vocabulary grew beyond its reserve"
    );
    let count_digits = usize::MAX.ilog10() as usize + 1;
    let header = "; total_items=".len() + count_digits + ", retained_items=[".len();
    let trailer_reserve = MAX_DIAGNOSTIC_MESSAGE_BYTES - 3_900;
    let summary_bytes = summary.len() + if summary.is_empty() { 0 } else { 2 };
    assert!(limit > summary_bytes + MAX_DIAGNOSTIC_CONTEXT_BYTES + header + trailer_reserve);
    let mut output = String::new();
    let complete = {
        let mut writer = CapacityWriter {
            output: &mut output,
            max_len: limit,
            rejected: false,
        };
        fmt::write(&mut writer, original).is_ok() && !writer.rejected
    };
    if complete {
        assert!(output.len() <= limit);
        return BoundedProse(output);
    }
    output.clear();
    if !summary.is_empty() {
        output.push_str(summary);
        output.push_str("; ");
    }
    let context_start = output.len();
    let context_fits = {
        let mut writer = CapacityWriter {
            output: &mut output,
            max_len: context_start + MAX_DIAGNOSTIC_CONTEXT_BYTES,
            rejected: false,
        };
        fmt::write(&mut writer, context).is_ok() && !writer.rejected
    };
    if !context_fits {
        output.truncate(context_start);
        write_truncated_context(&mut output, context);
    }
    let items = items.into_iter();
    let total = items.len();
    write!(output, "; total_items={total}, retained_items=[").expect("string formatting");
    let mut retained = 0;
    for item in items {
        let checkpoint = output.len();
        let fits = {
            let mut writer = CapacityWriter {
                output: &mut output,
                max_len: limit - (MAX_DIAGNOSTIC_MESSAGE_BYTES - 3_900),
                rejected: false,
            };
            let result = if retained == 0 {
                write!(writer, "{item:?}")
            } else {
                write!(writer, ", {item:?}")
            };
            result.is_ok() && !writer.rejected
        };
        if !fits {
            output.truncate(checkpoint);
            break;
        }
        retained += 1;
    }
    write!(output, "], omitted_items={}", total - retained).expect("string formatting");
    assert!(output.len() <= limit);
    BoundedProse(output)
}

impl BalancedWriter {
    pub fn new(
        max_output_bytes: usize,
        truncation_reserve: usize,
        truncation_style: TruncationStyle,
    ) -> Self {
        Self {
            output: String::new(),
            max_output_bytes,
            truncation_reserve,
            truncation_style,
            open_forms: 0,
            truncated: None,
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated.is_some()
    }

    pub fn open(&mut self, depth: usize, line: &str) -> bool {
        self.open_with(depth, |writer| writer.write_str(line))
    }

    pub fn open_with(
        &mut self,
        depth: usize,
        render: impl FnOnce(&mut dyn fmt::Write) -> fmt::Result,
    ) -> bool {
        if !self.write_line(depth, self.open_forms.saturating_add(1), render) {
            return false;
        }
        self.open_forms += 1;
        true
    }

    pub fn line(&mut self, depth: usize, line: &str) -> bool {
        self.line_with(depth, |writer| writer.write_str(line))
    }

    pub fn line_with(
        &mut self,
        depth: usize,
        render: impl FnOnce(&mut dyn fmt::Write) -> fmt::Result,
    ) -> bool {
        self.write_line(depth, self.open_forms, render)
    }

    pub fn close(&mut self, depth: usize) -> bool {
        let remaining = self.open_forms.saturating_sub(1);
        if !self.write_line(depth, remaining, |writer| writer.write_char(')')) {
            return false;
        }
        self.open_forms = remaining;
        true
    }

    pub fn truncate(&mut self, reason: &'static str) {
        self.truncated.get_or_insert(reason);
    }

    fn write_line(
        &mut self,
        depth: usize,
        prospective_open_forms: usize,
        render: impl FnOnce(&mut dyn fmt::Write) -> fmt::Result,
    ) -> bool {
        if self.is_truncated() {
            return false;
        }
        let checkpoint = self.output.len();
        let indent = depth.saturating_mul(2);
        let reserve = self
            .truncation_reserve
            .saturating_add(prospective_open_forms);
        let max_line_end = self
            .max_output_bytes
            .saturating_sub(reserve)
            .saturating_sub(1);
        if checkpoint.saturating_add(indent) > max_line_end {
            self.truncate("output byte limit reached");
            return false;
        }
        self.output.extend(std::iter::repeat_n(' ', indent));

        let (result, rejected) = {
            let mut writer = CapacityWriter {
                output: &mut self.output,
                max_len: max_line_end,
                rejected: false,
            };
            let result = render(&mut writer);
            (result, writer.rejected)
        };
        if result.is_err() || rejected {
            self.output.truncate(checkpoint);
            self.truncate("output byte limit reached");
            return false;
        }
        self.output.push('\n');
        true
    }

    pub fn finish(mut self) -> (String, bool) {
        let truncated = self.is_truncated();
        if let Some(reason) = self.truncated {
            let marker_start = self.output.len();
            match self.truncation_style {
                TruncationStyle::Positional => {
                    writeln!(self.output, "(truncated {})", quoted(reason))
                }
                TruncationStyle::ReasonAttribute => {
                    writeln!(self.output, "(truncated :reason {})", quoted(reason))
                }
            }
            .expect("writing to a string cannot fail");
            self.output
                .extend(std::iter::repeat_n(')', self.open_forms));
            if self.open_forms > 0 {
                self.output.push('\n');
            }
            self.open_forms = 0;
            debug_assert!(
                self.output.len() <= self.max_output_bytes,
                "truncation marker exceeded its {}-byte reserve by {} bytes",
                self.truncation_reserve,
                self.output.len().saturating_sub(marker_start)
            );
        }
        debug_assert!(truncated || self.open_forms == 0);
        (self.output, truncated)
    }
}

#[derive(Clone, Copy)]
pub struct Quoted<'a>(&'a str);

pub const fn quoted(value: &str) -> Quoted<'_> {
    Quoted(value)
}

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_char('"')?;
        let mut plain_start = 0;
        for (offset, character) in self.0.char_indices() {
            let escaped = match character {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\u{08}' => "\\b",
                '\u{0c}' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                character if character <= '\u{1f}' => {
                    formatter.write_str(&self.0[plain_start..offset])?;
                    write!(formatter, "\\u{:04x}", u32::from(character))?;
                    plain_start = offset + character.len_utf8();
                    continue;
                }
                _ => {
                    if offset.saturating_sub(plain_start) >= QUOTED_CHUNK_BYTES {
                        formatter.write_str(&self.0[plain_start..offset])?;
                        plain_start = offset;
                    }
                    continue;
                }
            };
            formatter.write_str(&self.0[plain_start..offset])?;
            formatter.write_str(escaped)?;
            plain_start = offset + character.len_utf8();
        }
        formatter.write_str(&self.0[plain_start..])?;
        formatter.write_char('"')
    }
}

/// Properties of the transactional writer and the JSON-style quoting.
///
/// `BalancedWriter` is checked against a model written from its documented
/// contract, not from its code: a line is accepted only while the output, the
/// truncation reserve, and one closing parenthesis per open form still fit in
/// the byte limit; a rejected line leaves no trace; every open form is closed
/// by `finish`. `quoted` is checked against `serde_json`, which implements the
/// JSON string escaping the renderers promise.
#[cfg(test)]
mod bounded_output_properties {
    use super::{BalancedWriter, BoundedProse, TruncationStyle, quoted};
    use proptest::prelude::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12312: aggregated diagnostic reasons exceeded the policy prose bound"
    )]
    fn diagnostic_items_preserve_complete_text_and_omit_only_whole_items() {
        use super::bounded_diagnostic_items;
        let short = ["one", "two"];
        assert_eq!(
            bounded_diagnostic_items(
                format_args!("reasons: {short:?}"),
                format_args!("reasons"),
                &short
            ),
            BoundedProse::fixed("reasons: [\"one\", \"two\"]")
        );
        let items = [
            "first".to_owned(),
            "\u{e9}".repeat(30_000),
            "last".to_owned(),
        ];
        let message = bounded_diagnostic_items(
            format_args!("reasons: {items:?}"),
            format_args!("reasons"),
            &items,
        );
        assert!(message.len() <= super::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(message.contains("total_items=3, retained_items=[\"first\"]"));
        assert!(message.ends_with("omitted_items=2"));
        let context = "x".repeat(5_000);
        let message = bounded_diagnostic_items(
            format_args!("{context}: {short:?}"),
            format_args!("{context}"),
            &short,
        );
        assert!(message.len() <= super::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(message.contains("... (context_bytes=5000, context_digest="));
        assert!(message.ends_with("omitted_items=0"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17777: an overlong fallback context was replaced by one anonymous marker, so distinct files collapsed into one diagnostic"
    )]
    fn overlong_context_keeps_prefix_and_distinguishing_digest() {
        use super::{MAX_DIAGNOSTIC_CONTEXT_BYTES, bounded_diagnostic_items};
        let items = ["d".repeat(5_000)];
        let render = |context: &str| {
            bounded_diagnostic_items(
                format_args!("{context}: {items:?}"),
                format_args!("{context}"),
                &items,
            )
        };
        let shared = format!("reason_label: {}", "p/".repeat(400));
        let left = render(&format!("{shared}Left.cs"));
        let right = render(&format!("{shared}Right.cs"));
        assert_ne!(left, right);
        for message in [&left, &right] {
            assert!(message.starts_with("reason_label: p/p/"));
            assert!(message.len() <= super::MAX_DIAGNOSTIC_MESSAGE_BYTES);
            let context = message.split("; total_items=").next().unwrap();
            assert!(context.len() <= MAX_DIAGNOSTIC_CONTEXT_BYTES);
        }
        assert!(left.contains("... (context_bytes=821, context_digest="));
        assert!(right.contains("... (context_bytes=822, context_digest="));

        let at_limit = "x".repeat(MAX_DIAGNOSTIC_CONTEXT_BYTES);
        assert!(render(&at_limit).starts_with(&format!("{at_limit}; total_items=1")));
        let over_limit = "x".repeat(MAX_DIAGNOSTIC_CONTEXT_BYTES + 1);
        assert!(render(&over_limit).contains("... (context_bytes=769, context_digest="));
    }

    #[test]
    fn truncated_context_is_char_safe_and_independent_of_fragmentation() {
        use super::bounded_diagnostic_items;
        let items = ["d".repeat(5_000)];
        let head = "\u{e9}".repeat(500);
        let tail = "\u{1f600}".repeat(100);
        let whole = format!("{head}{tail}");
        let fragmented = bounded_diagnostic_items(
            format_args!("{whole}: {items:?}"),
            format_args!("{head}{tail}"),
            &items,
        );
        let single = bounded_diagnostic_items(
            format_args!("{whole}: {items:?}"),
            format_args!("{whole}"),
            &items,
        );
        assert_eq!(fragmented, single);
        let prefix = fragmented.split("... (context_bytes=").next().unwrap();
        assert!(prefix.chars().all(|character| character == '\u{e9}'));
        assert!(fragmented.contains(&format!("context_bytes={}", whole.len())));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12482: summary causes must survive oversized context and detail records"
    )]
    fn diagnostic_summary_precedes_context_and_whole_details() {
        use super::bounded_diagnostic_items_with_summary;
        let context = "c".repeat(5_000);
        let items = ["x".repeat(5_000), "last".to_owned()];
        let summary = "cause_kinds={SelectedRuntimeAccess, SelectedAncestorStore}";
        let message = bounded_diagnostic_items_with_summary(
            format_args!("{context}: {items:?}"),
            summary,
            format_args!("{context}"),
            &items,
        );
        assert!(message.starts_with(&format!("{summary}; cccc")));
        assert!(message.len() <= super::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(message.contains("... (context_bytes=5000, context_digest="));
        assert!(message.contains("total_items=2, retained_items=[]"));
        assert!(message.ends_with("omitted_items=2"));
        assert_eq!(
            bounded_diagnostic_items_with_summary(
                format_args!("complete"),
                summary,
                format_args!("context"),
                &items,
            ),
            BoundedProse::fixed("complete")
        );
    }

    #[test]
    fn bounded_context_is_exact_or_truncated_with_distinguishing_digest() {
        use super::{MAX_DIAGNOSTIC_CONTEXT_BYTES, bounded_diagnostic_context};

        let short = "module=jinja2 publication=Acquired";
        let exact = bounded_diagnostic_context(format_args!("{short}"));
        assert_eq!(&*exact, short);

        let shared = "x".repeat(2_000);
        let left = bounded_diagnostic_context(format_args!("{shared}left"));
        let right = bounded_diagnostic_context(format_args!("{shared}right"));
        for message in [&left, &right] {
            assert!(message.len() <= MAX_DIAGNOSTIC_CONTEXT_BYTES);
            assert!(message.starts_with(&shared[..256]));
            assert!(
                message.contains("... (context_bytes=") && message.contains(", context_digest="),
                "{message}"
            );
        }
        assert_ne!(left, right);
    }

    /// Large enough for the longest marker plus its trailing newlines.
    const RESERVE: usize = 60;
    const LIMIT_REASON: &str = "output byte limit reached";

    #[derive(Debug, Clone)]
    enum Op {
        Open(usize, Vec<String>),
        Line(usize, Vec<String>),
        Close(usize),
        Truncate(&'static str),
    }

    /// Text pieces without parentheses, so the output's parenthesis balance
    /// depends only on the writer. Several pieces exercise a render closure
    /// that fails after part of a line is already written.
    fn pieces() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec("[a-z ]{0,8}", 0..4)
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            3 => (0usize..8, pieces()).prop_map(|(d, p)| Op::Open(d, p)),
            4 => (0usize..8, pieces()).prop_map(|(d, p)| Op::Line(d, p)),
            3 => (0usize..8).prop_map(Op::Close),
            1 => prop_oneof![Just("first"), Just("second")].prop_map(Op::Truncate),
        ]
    }

    fn style() -> impl Strategy<Value = TruncationStyle> {
        prop_oneof![
            Just(TruncationStyle::Positional),
            Just(TruncationStyle::ReasonAttribute)
        ]
    }

    fn write_pieces(writer: &mut dyn std::fmt::Write, pieces: &[String]) -> std::fmt::Result {
        for piece in pieces {
            writer.write_str(piece)?;
        }
        Ok(())
    }

    /// Reference model: the line a successful operation appends.
    fn reference_line(depth: usize, body: &str) -> String {
        format!("{}{body}\n", " ".repeat(depth * 2))
    }

    fn marker(style: TruncationStyle, reason: &str) -> String {
        match style {
            TruncationStyle::Positional => format!("(truncated {})\n", quoted(reason)),
            TruncationStyle::ReasonAttribute => {
                format!("(truncated :reason {})\n", quoted(reason))
            }
        }
    }

    struct Model {
        expected: String,
        open_forms: usize,
        reason: Option<&'static str>,
    }

    impl Model {
        fn new() -> Self {
            Self {
                expected: String::new(),
                open_forms: 0,
                reason: None,
            }
        }

        /// Accepts the line only when the output, the reserve, and one `)` per
        /// open form (counting this operation's effect) still fit.
        fn offer(&mut self, max: usize, line: String, forms_after: usize) -> bool {
            if self.reason.is_none()
                && self.expected.len() + line.len() + RESERVE + forms_after <= max
            {
                self.expected.push_str(&line);
                self.open_forms = forms_after;
                return true;
            }
            self.reason.get_or_insert(LIMIT_REASON);
            false
        }

        fn finish(mut self, style: TruncationStyle) -> (String, bool) {
            if let Some(reason) = self.reason {
                self.expected.push_str(&marker(style, reason));
                self.expected.push_str(&")".repeat(self.open_forms));
                if self.open_forms > 0 {
                    self.expected.push('\n');
                }
            }
            (self.expected, self.reason.is_some())
        }
    }

    /// Applies `ops` to a real writer and to the model, asserting that every
    /// operation reports the same acceptance as the model.
    fn run(max: usize, style: TruncationStyle, ops: &[Op]) -> ((String, bool), (String, bool)) {
        let mut writer = BalancedWriter::new(max, RESERVE, style);
        let mut model = Model::new();
        for op in ops {
            match op {
                Op::Open(depth, parts) => {
                    let line = reference_line(*depth, &format!("(f {}", parts.concat()));
                    let expected = model.offer(max, line, model.open_forms + 1);
                    let actual = writer.open_with(*depth, |w| {
                        w.write_str("(f ")?;
                        write_pieces(w, parts)
                    });
                    assert_eq!(actual, expected, "open {op:?}");
                }
                Op::Line(depth, parts) => {
                    let line = reference_line(*depth, &parts.concat());
                    let expected = model.offer(max, line, model.open_forms);
                    let actual = writer.line_with(*depth, |w| write_pieces(w, parts));
                    assert_eq!(actual, expected, "line {op:?}");
                }
                Op::Close(depth) => {
                    if model.open_forms == 0 {
                        continue;
                    }
                    let line = reference_line(*depth, ")");
                    let expected = model.offer(max, line, model.open_forms - 1);
                    let actual = writer.close(*depth);
                    assert_eq!(actual, expected, "close {op:?}");
                }
                Op::Truncate(reason) => {
                    writer.truncate(reason);
                    model.reason.get_or_insert(reason);
                }
            }
            assert_eq!(
                writer.is_truncated(),
                model.reason.is_some(),
                "after {op:?}"
            );
        }
        // `finish` requires an untruncated writer to have no open forms.
        if !writer.is_truncated() {
            while model.open_forms > 0 && model.reason.is_none() {
                let line = reference_line(0, ")");
                let expected = model.offer(max, line, model.open_forms - 1);
                assert_eq!(writer.close(0), expected, "closing trailer");
            }
        }
        (writer.finish(), model.finish(style))
    }

    fn count(text: &str, needle: char) -> usize {
        text.chars().filter(|c| *c == needle).count()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Any operation sequence under any limit: the output equals the
        /// model's (so rejected lines leave no partial text), stays within the
        /// limit, and has balanced parentheses. The truncation flag is true
        /// exactly when content was dropped or `truncate` was called.
        #[test]
        fn bounded_writer_matches_model_and_stays_balanced(
            max in (RESERVE + 1)..(RESERVE + 400),
            style in style(),
            ops in prop::collection::vec(op(), 0..40),
        ) {
            let ((output, truncated), (expected, expected_truncated)) = run(max, style, &ops);
            prop_assert_eq!(&output, &expected);
            prop_assert_eq!(truncated, expected_truncated);
            prop_assert!(output.len() <= max, "{} > {}", output.len(), max);
            prop_assert_eq!(count(&output, '('), count(&output, ')'));
        }

        /// With a limit far above the content, the output is the unbounded
        /// rendering of the same operations and nothing is truncated.
        #[test]
        fn huge_limit_equals_unbounded_rendering(
            style in style(),
            ops in prop::collection::vec(op(), 0..40),
        ) {
            let mut ops: Vec<Op> = ops
                .into_iter()
                .filter(|op| !matches!(op, Op::Truncate(_)))
                .collect();
            // Close every open form so an untruncated writer ends balanced.
            let mut open = 0usize;
            for op in &ops {
                match op {
                    Op::Open(..) => open += 1,
                    Op::Close(_) if open > 0 => open -= 1,
                    _ => {}
                }
            }
            ops.extend((0..open).map(|_| Op::Close(0)));

            let ((output, truncated), _) = run(1 << 20, style, &ops);
            let mut reference = String::new();
            let mut open = 0usize;
            for op in &ops {
                match op {
                    Op::Open(d, p) => {
                        open += 1;
                        reference.push_str(&reference_line(*d, &format!("(f {}", p.concat())));
                    }
                    Op::Line(d, p) => reference.push_str(&reference_line(*d, &p.concat())),
                    Op::Close(d) if open > 0 => {
                        open -= 1;
                        reference.push_str(&reference_line(*d, ")"));
                    }
                    _ => {}
                }
            }
            prop_assert!(!truncated);
            prop_assert_eq!(output, reference);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// `quoted` is JSON string escaping, including control characters and
        /// inputs longer than its internal chunk size.
        #[test]
        fn quoted_matches_json_string_encoding(
            text in prop::collection::vec(
                prop_oneof![
                    4 => any::<char>(),
                    2 => (0u8..0x20).prop_map(char::from),
                    1 => Just('"'),
                    1 => Just('\\'),
                    1 => Just('\u{e9}'),
                    1 => Just('\u{1f600}'),
                ],
                0..3000,
            ).prop_map(|chars| chars.into_iter().collect::<String>()),
        ) {
            let rendered = quoted(&text).to_string();
            prop_assert_eq!(&rendered, &serde_json::to_string(&text).unwrap());
            prop_assert_eq!(serde_json::from_str::<String>(&rendered).unwrap(), text);
        }
    }

    /// A render closure that fails after writing part of a line, and one that
    /// writes more than fits, both roll the line back.
    #[test]
    fn failed_or_oversized_render_rolls_back_the_line() {
        let mut writer = BalancedWriter::new(200, RESERVE, TruncationStyle::Positional);
        assert!(writer.line(0, "kept"));
        assert!(!writer.line_with(1, |w| {
            w.write_str("partial")?;
            Err(std::fmt::Error)
        }));
        assert!(writer.is_truncated());
        let (output, truncated) = writer.finish();
        assert!(truncated);
        assert_eq!(output, "kept\n(truncated \"output byte limit reached\")\n");

        let mut writer = BalancedWriter::new(100, RESERVE, TruncationStyle::ReasonAttribute);
        assert!(writer.open(0, "(f"));
        assert!(!writer.line_with(1, |w| write!(w, "{}", "x".repeat(80))));
        let (output, truncated) = writer.finish();
        assert!(truncated);
        assert_eq!(
            output,
            "(f\n(truncated :reason \"output byte limit reached\")\n)\n"
        );
    }
}

#[cfg(test)]
mod bounded_prose_tests {
    use super::*;

    #[test]
    fn semantic_counter_suffix_keeps_reserved_base_marker() {
        let suffix = format!(
            "; resident_refusals={} effective_capacity={}",
            u64::MAX,
            u64::MAX
        );
        assert!(suffix.len() <= BUDGET_ANNOTATION_RESERVE);
        assert!(format!("; skipped {} units", usize::MAX).len() <= BUDGET_ANNOTATION_RESERVE);
        let input = "x".repeat(MAX_DIAGNOSTIC_MESSAGE_BYTES * 2);
        let base =
            BoundedProse::format_reserving(BUDGET_ANNOTATION_RESERVE, format_args!("{input}"));
        let marker = base
            .as_str()
            .split_once("... (message_bytes=")
            .unwrap()
            .1
            .to_owned();
        let combined = base.with_reserved_suffix(format_args!("{suffix}"));
        assert!(combined.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(combined.ends_with(&format!("{marker}{suffix}")));
        crate::profiling::FORCE_COUNTERS.store(true, std::sync::atomic::Ordering::Relaxed);
        let before = crate::profiling::counters_snapshot()
            .unwrap()
            .get("bounded_prose.unreserved_suffix")
            .copied()
            .unwrap_or(0);
        let skipped = format!("; skipped {} units", usize::MAX);
        let base_text = "b".repeat(MAX_DIAGNOSTIC_MESSAGE_BYTES - BUDGET_ANNOTATION_RESERVE);
        let mut reserved =
            BoundedProse::format_reserving(BUDGET_ANNOTATION_RESERVE, format_args!("{base_text}"));
        for _ in 0..MAX_SKIPPED_ANNOTATIONS {
            reserved = reserved.with_reserved_suffix(format_args!("{skipped}"));
        }
        assert_eq!(
            reserved.as_str(),
            format!("{base_text}{}", skipped.repeat(MAX_SKIPPED_ANNOTATIONS))
        );
        assert_eq!(
            crate::profiling::counters_snapshot()
                .unwrap()
                .get("bounded_prose.unreserved_suffix")
                .copied()
                .unwrap_or(0),
            before
        );
        let unreserved =
            BoundedProse::format(format_args!("{}", "x".repeat(MAX_DIAGNOSTIC_MESSAGE_BYTES)));
        let result = unreserved.with_reserved_suffix(format_args!("{suffix}"));
        assert!(result.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(result.contains("message_bytes="));
        let after =
            crate::profiling::counters_snapshot().unwrap()["bounded_prose.unreserved_suffix"];
        assert!(after > before);
    }

    #[test]
    fn bounded_format_and_wire() {
        let fitting = format!("path={} count={}", "example", 42);
        assert_eq!(
            BoundedProse::format(format_args!("path={} count={}", "example", 42)).as_str(),
            fitting
        );
        let prefix = "a".repeat(MAX_DIAGNOSTIC_MESSAGE_BYTES - 74);
        let a = format!("{prefix}é{}x", "z".repeat(100));
        let b = format!("{prefix}é{}y", "z".repeat(100));
        crate::profiling::FORCE_COUNTERS.store(true, std::sync::atomic::Ordering::Relaxed);
        let before = crate::profiling::counters_snapshot()
            .unwrap()
            .get("diagnostic.message_overflow")
            .copied()
            .unwrap_or(0);
        let first = BoundedProse::format(format_args!("{a}"));
        let second = BoundedProse::format(format_args!("{b}"));
        assert!(first.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(first.contains(&format!("message_bytes={}", a.len())));
        assert_ne!(first, second);
        assert!(first.starts_with(&prefix));
        assert!(first.as_str()[prefix.len()..].starts_with("... (message_bytes="));
        let after = crate::profiling::counters_snapshot().unwrap()["diagnostic.message_overflow"];
        assert!(after >= before + 2);
        let max = "x".repeat(MAX_DIAGNOSTIC_MESSAGE_BYTES);
        let json = serde_json::to_string(&max).unwrap();
        let parsed: BoundedProse = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
        assert!(
            serde_json::from_str::<BoundedProse>(&serde_json::to_string(&(max + "x")).unwrap())
                .is_err()
        );
        assert_eq!(
            serde_json::to_value(schemars::schema_for!(BoundedProse)).unwrap(),
            serde_json::to_value(schemars::schema_for!(String)).unwrap()
        );
    }
}
