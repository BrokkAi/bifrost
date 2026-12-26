//! Workspace-relative path normalization shared by every Bifrost surface.
//!
//! The analyzer-facing resolver that turns a caller-supplied literal into a
//! [`ProjectFile`] lives in `brokk-bifrost-analysis` instead: it reads a
//! workspace listing off an `IAnalyzer`, which is above this crate.

use std::borrow::Cow;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::analyzer::ProjectFile;

/// Whether an I/O failure means a selected path was removed, including a
/// child whose former directory has been replaced by a regular file.
pub fn is_removed_path_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::NotADirectory
            | std::io::ErrorKind::IsADirectory
    )
}

/// Strip a native filesystem prefix, respecting Windows path casing.
#[cfg(windows)]
pub fn strip_native_path_prefix(path: &Path, root: &Path) -> Option<PathBuf> {
    let mut path_components = path.components();
    for root_component in root.components() {
        let path_component = path_components.next()?;
        if !path_component
            .as_os_str()
            .eq_ignore_ascii_case(root_component.as_os_str())
        {
            return None;
        }
    }
    Some(path_components.as_path().to_path_buf())
}

/// Strip a native filesystem prefix, respecting Windows path casing.
#[cfg(not(windows))]
pub fn strip_native_path_prefix(path: &Path, root: &Path) -> Option<PathBuf> {
    path.strip_prefix(root).ok().map(Path::to_path_buf)
}

pub fn normalize_pattern(pattern: &str) -> String {
    pattern.replace('\\', "/")
}

/// Whether `pattern` contains any supported glob metacharacter.
pub fn contains_glob_syntax(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

/// Whether a caller-supplied path selector is a glob. A Windows verbatim
/// prefix (`\\?\C:\`) is not part of the pattern, so only what follows it is
/// checked: the `?` in the prefix is not glob syntax, and an absolute
/// verbatim spelling of a literal file stays a literal.
pub fn selector_has_glob_syntax(raw: &str) -> bool {
    #[cfg(windows)]
    {
        let mut components = Path::new(raw).components();
        if let Some(Component::Prefix(prefix)) = components.next()
            && prefix.kind().is_verbatim()
        {
            return contains_glob_syntax(components.as_path().to_string_lossy().as_ref());
        }
    }
    contains_glob_syntax(raw)
}

/// Whether a failed lookup proves that no entry exists at the path: the entry
/// is missing, or (on Windows) the name is one the filesystem cannot
/// represent, so nothing can exist under it. Windows rejects `*`, `?`, `<`,
/// `>`, `|` and `"` in a name with `ERROR_INVALID_NAME`; such a spelling (a
/// glob tried as a literal first, or a symbol that looks like a path) is
/// absent, never a containment refusal. Elsewhere `InvalidFilename` is
/// `ENAMETOOLONG`, which a whole pathname over `PATH_MAX` raises even when
/// the entry exists, so it stays an uncertain answer.
pub fn is_absent_entry_error(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || (cfg!(windows) && error.kind() == std::io::ErrorKind::InvalidFilename)
}

/// Whether Win32 cannot represent any component of this workspace-relative
/// path as a live file name because it contains `:`.
///
/// A colon separates an NTFS alternate data stream from its base file, so a
/// spelling such as `enum_probe::E` can never name source and the project
/// refuses to probe it. It can still be a symbol spelling or an analyzer-owned
/// coordinate, so a literal resolver reports it absent rather than refused.
pub fn is_windows_alternate_data_stream_path(path: &Path) -> bool {
    cfg!(windows)
        && path.components().any(|component| {
            matches!(component, Component::Normal(name) if name.as_encoded_bytes().contains(&b':'))
        })
}

/// Return the exact portable key for a normal, nonempty relative path.
pub fn exact_rel_path_key(path: &Path) -> Option<String> {
    let mut key = String::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return None;
        };
        let part = part.to_str()?;
        if part.is_empty() || part.contains(['/', '\\', '\0']) {
            return None;
        }
        if !key.is_empty() {
            key.push('/');
        }
        key.push_str(part);
    }
    if key.is_empty() {
        return None;
    }
    let native = path.to_str()?;
    #[cfg(windows)]
    let native = native.replace('\\', "/");
    if native != key {
        return None;
    }
    Some(key)
}

/// Render a legacy display key; non-UTF-8 and Unix backslashes are lossy.
pub fn rel_path_string(file: &ProjectFile) -> String {
    file.rel_path().to_string_lossy().replace('\\', "/")
}

/// Order two files exactly as comparing their [`rel_path_string`] values.
///
/// Valid Unicode paths compare without allocating: `String` order is byte
/// order, and replacing the single-byte `\` with `/` maps bytes one to one.
/// Only a non-Unicode path falls back to the two lossy strings, which are
/// transient and bounded by the two path lengths, not by any caller's count.
pub fn compare_rel_path_strings(left: &ProjectFile, right: &ProjectFile) -> std::cmp::Ordering {
    fn slash_bytes(path: &str) -> impl Iterator<Item = u8> + '_ {
        path.bytes()
            .map(|byte| if byte == b'\\' { b'/' } else { byte })
    }
    match (left.rel_path().to_str(), right.rel_path().to_str()) {
        (Some(left), Some(right)) => slash_bytes(left).cmp(slash_bytes(right)),
        _ => rel_path_string(left).cmp(&rel_path_string(right)),
    }
}

/// Whether `path` starts with a Windows drive-absolute prefix.
pub fn is_windows_absolute_path(path: &str) -> bool {
    has_drive_letter_prefix(path) && matches!(path.as_bytes().get(2), Some(b'/' | b'\\'))
}

/// Render a workspace-relative path as a slash-separated key by joining its
/// path components. A backslash that is part of a Unix filename stays literal.
pub fn workspace_relative_slash_path(path: &Path) -> String {
    display_workspace_relative_slash_path(path).to_string()
}

/// Borrow a slash-separated path formatter without allocating lossy strings.
///
/// Components and lossy replacement match [`workspace_relative_slash_path`],
/// including literal Unix backslashes. `OsStr::display` streams replacements
/// for invalid bytes or unpaired Windows surrogates directly to the writer.
pub fn display_workspace_relative_slash_path(path: &Path) -> impl fmt::Display + '_ {
    struct SlashPath<'a>(&'a Path);

    impl fmt::Display for SlashPath<'_> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            for (index, component) in self.0.components().enumerate() {
                if index != 0 {
                    formatter.write_str("/")?;
                }
                write!(formatter, "{}", component.as_os_str().display())?;
            }
            Ok(())
        }
    }

    SlashPath(path)
}

/// The path-suffix key `path` denotes: its `Normal` components joined with
/// `/`, or `None` when it has none.
///
/// This is the spelling both halves of the tier demand record (#1865) agree on.
/// A demand key is recorded from the target text of an import directive that
/// resolved to nothing, and a candidate file is tested by generating
/// [`path_suffix_keys`] of its workspace-relative path: a hit means the file
/// could satisfy that directive.
///
/// Non-`Normal` components (`.`, `..`, a root, a Windows prefix) are dropped
/// rather than rejected, which widens the key -- `../gen/x.inc` records
/// `gen/x.inc`. Widening is the safe direction: the demand record decides
/// whether to *re-derive*, so an over-broad key costs one derivation and a
/// too-narrow one would silently drop a file from the index.
pub fn path_suffix_key(path: &Path) -> Option<String> {
    let mut key = String::new();
    for part in normal_path_components(path) {
        if !key.is_empty() {
            key.push('/');
        }
        key.push_str(&part);
    }
    (!key.is_empty()).then_some(key)
}

fn normal_path_components(path: &Path) -> impl Iterator<Item = Cow<'_, str>> {
    path.components().filter_map(|component| match component {
        Component::Normal(part) => Some(part.to_string_lossy()),
        _ => None,
    })
}

/// Every suffix of `path`'s `Normal` components as a [`path_suffix_key`],
/// longest first: `a/b/c.inc` yields `a/b/c.inc`, `b/c.inc`, `c.inc`.
///
/// A recorded demand key matches `path` exactly when it is one of these, which
/// is the same relation `#include` resolution uses -- full workspace-relative
/// path, includer-relative path, and the trailing-components fallback are all
/// component suffixes of the file that satisfies them.
pub fn path_suffix_keys(path: &Path) -> Vec<String> {
    let parts: Vec<String> = normal_path_components(path)
        .map(|part| part.into_owned())
        .collect();
    (0..parts.len())
        .map(|start| parts[start..].join("/"))
        .collect()
}

/// Normalize a portable client path, accepting either slash as a separator.
/// Leading separators are stripped for workspace selector compatibility.
pub fn workspace_rel_path(input: &str) -> Option<PathBuf> {
    let normalized = normalize_pattern(input);
    let rel = native_workspace_rel_path(normalized.trim_start_matches('/'))?;
    // Portable client selectors reject foreign drive spellings on every host.
    if rel.components().any(|component| {
        matches!(component,
        Component::Normal(part) if has_drive_letter_prefix(&part.to_string_lossy()))
    }) {
        return None;
    }
    Some(rel)
}

/// Normalize a native workspace-relative path without interpreting filename
/// characters as foreign separators. Reject roots and parents; Windows also
/// rejects drive prefixes.
// On Windows the drive-letter test runs on every component, not only on the head of the
// input. `PathBuf::push` replaces the whole buffer when the pushed segment
// carries a prefix but no root, so a drive-shaped segment is a workspace escape
// wherever it sits: on Windows `./C:/x` would otherwise accumulate to the
// drive-relative `C:x`, and `workspace_root.join("C:x")` resolves against drive
// C's current directory rather than the workspace. A head-only test also left
// the accepted form outside the function's own domain -- `./a:` was accepted as
// `a:`, which the head test then rejected -- so per-component rejection is what
// makes an accepted path a fixed point.
pub fn native_workspace_rel_path(input: &str) -> Option<PathBuf> {
    if input.is_empty() {
        return None;
    }
    let path = Path::new(input);
    if path.is_absolute() || path.has_root() {
        return None;
    }
    let mut rel = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                #[cfg(windows)]
                if has_drive_letter_prefix(&part.to_string_lossy()) {
                    return None;
                }
                rel.push(part);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if rel.as_os_str().is_empty() {
        return None;
    }
    Some(rel)
}

/// Normalize `path` against a relative base, rejecting attempts to escape it.
pub fn normalize_relative_path_from(base: &Path, path: &Path) -> Option<PathBuf> {
    let mut normalized = base.to_path_buf();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                normalized.pop().then_some(())?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

pub fn has_drive_letter_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(c1), Some(':')) if c1.is_ascii_alphabetic()
    )
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push((high << 4) | low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        contains_glob_syntax, display_workspace_relative_slash_path, is_windows_absolute_path,
        normalize_relative_path_from, percent_decode, workspace_rel_path,
        workspace_relative_slash_path,
    };
    use std::path::{Path, PathBuf};

    /// The spellings that decide a rev:path split (`C:\x` is a path, not rev
    /// `C`) and a workspace-escape check: only a drive letter, a colon, and a
    /// separator make a drive-absolute path.
    #[test]
    fn is_windows_absolute_path_distinguishes_windows_path_forms() {
        for absolute in ["C:\\", "C:/", "c:\\dir\\f.rs", "Z:/dir/f.rs", "C:\\a:b"] {
            assert!(is_windows_absolute_path(absolute), "rejected {absolute:?}");
        }
        for other in [
            "",
            "C",
            "C:",
            "C:foo",
            "C:foo\\bar",
            "\\\\server\\share\\f.rs",
            "//server/share/f.rs",
            "\\\\?\\C:\\f.rs",
            "/C:/f.rs",
            "./C:/f.rs",
            "1:/f.rs",
            "src/main.rs",
        ] {
            assert!(!is_windows_absolute_path(other), "accepted {other:?}");
        }
    }

    #[test]
    fn contains_glob_syntax_recognizes_each_metacharacter() {
        for glob in ["*", "src/**/*.rs", "a?c", "[ab]", "dir/[", "trail*"] {
            assert!(contains_glob_syntax(glob), "missed {glob:?}");
        }
        for literal in [
            "",
            "src/main.rs",
            "a{b,c}",
            "a!b",
            "dir\\file",
            "na\u{ef}ve",
        ] {
            assert!(!contains_glob_syntax(literal), "flagged {literal:?}");
        }
    }

    /// Climbing above the base is the escape the function exists to reject,
    /// but climbing back down to the base itself is allowed.
    #[test]
    fn normalize_relative_path_from_rejects_escape_and_anchors() {
        let base = Path::new("a/b");
        assert_eq!(
            normalize_relative_path_from(base, Path::new("../c")),
            Some(PathBuf::from("a").join("c")),
        );
        assert_eq!(
            normalize_relative_path_from(base, Path::new("../..")),
            Some(PathBuf::new()),
        );
        assert_eq!(
            normalize_relative_path_from(base, Path::new("../../..")),
            None
        );
        assert_eq!(normalize_relative_path_from(base, Path::new("/abs")), None);
        assert_eq!(
            normalize_relative_path_from(Path::new(""), Path::new("./x/./y")),
            Some(PathBuf::from("x").join("y")),
        );
    }

    #[test]
    fn workspace_relative_slash_path_joins_components() {
        let path = Path::new("src").join("main.rs");
        assert_eq!("src/main.rs", workspace_relative_slash_path(&path));
    }

    #[cfg(unix)]
    #[test]
    fn workspace_relative_slash_path_preserves_literal_unix_backslash() {
        assert_eq!(
            r"literal\backslash.rs",
            workspace_relative_slash_path(Path::new(r"literal\backslash.rs")),
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14068: normalized site paths allocated before owner admission"
    )]
    fn workspace_relative_slash_formatter_preserves_component_boundaries() {
        use crate::admitted_text::AdmittedText;
        use crate::retention_budget::RetentionBudget;

        let owner = RetentionBudget::for_test_capacity(4096);
        for spelling in [
            "",
            ".",
            "./a//b/./../c",
            "/a//b",
            r"literal\backslash.rs",
            "a/\u{e9}/file",
        ] {
            let path = Path::new(spelling);
            let expected = path
                .components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let admitted = AdmittedText::try_format(
                &owner,
                format_args!("{}", display_workspace_relative_slash_path(path)),
            )
            .unwrap();
            assert_eq!(&*admitted, expected);
            assert_eq!(workspace_relative_slash_path(path), expected);
            drop(admitted);
            assert_eq!(owner.accounted_bytes(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14068: lossy Unix site paths allocated temporary strings before admission"
    )]
    fn workspace_relative_slash_formatter_preserves_non_utf8_unix_names() {
        use crate::admitted_text::AdmittedText;
        use crate::retention_budget::RetentionBudget;
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"./a/\xf0\x9f/..\xff\xf0\x9f\x92\xa9"));
        let owner = RetentionBudget::for_test_capacity(4096);
        let admitted = AdmittedText::try_format(
            &owner,
            format_args!("{}", display_workspace_relative_slash_path(path)),
        )
        .unwrap();
        assert_eq!(&*admitted, "./a/\u{fffd}/..\u{fffd}\u{1f4a9}");
        assert_eq!(workspace_relative_slash_path(path), &*admitted);
    }

    #[cfg(windows)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14068: lossy Windows site paths allocated temporary strings before admission"
    )]
    fn workspace_relative_slash_formatter_preserves_unpaired_windows_surrogates() {
        use crate::admitted_text::AdmittedText;
        use crate::retention_budget::RetentionBudget;
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_wide(&[
            0x43, 0x3a, 0x5c, 0xd800, 0x5c, 0xdc00,
        ]));
        let expected = path
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let owner = RetentionBudget::for_test_capacity(4096);
        let admitted = AdmittedText::try_format(
            &owner,
            format_args!("{}", display_workspace_relative_slash_path(&path)),
        )
        .unwrap();
        assert_eq!(&*admitted, expected);
        assert_eq!(workspace_relative_slash_path(&path), expected);
    }

    #[test]
    fn percent_decode_handles_unicode_spaces_and_malformed_escapes() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("%E2%9C%93"), "✓");
        assert_eq!(percent_decode("plain/path"), "plain/path");
        assert_eq!(percent_decode("incomplete%2"), "incomplete%2");
        assert_eq!(percent_decode("invalid%XZ"), "invalid%XZ");
    }

    /// A drive-shaped segment is rejected wherever it sits, not only at the
    /// head of the input. On Windows `PathBuf::push` replaces the accumulated
    /// buffer for such a segment, so `./C:/x` would otherwise be accepted as
    /// the drive-relative `C:x` and `workspace_root.join("C:x")` would resolve
    /// against drive C's current directory instead of the workspace. The
    /// leading `?` case is what a verbatim UNC spelling normalizes to after the
    /// root trim.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "92139ed3d8b9: a drive-shaped component inside the path could escape the workspace"
    )]
    fn workspace_rel_path_rejects_drive_shaped_components_anywhere() {
        for input in [
            "C:/x", "./C:/x", "a/C:/b", "a\\C:\\b", "./a:", "a:", "a/b:", "?/C:/x",
        ] {
            assert_eq!(workspace_rel_path(input), None, "accepted {input:?}");
        }
        assert_eq!(
            workspace_rel_path("./src/main.rs"),
            Some(PathBuf::from("src").join("main.rs")),
        );
    }
}

/// Generative tests for the workspace-relative path contract.
///
/// The bug class these guard is a path string that was interpreted by hand
/// instead of by the structured type: a `rev:path` split on `:` that ate a
/// Windows drive letter (8b0bd1e94), an evidence-row parse that rejected every
/// Windows path (4565dc3c0), and the workspace-escape hardening that says no
/// accepted path may leave the workspace root (a6bff4d37). Each property below
/// pins one function's contract as written in this file, so a future rewrite
/// that drifts from it fails here rather than at an MCP boundary.
#[cfg(test)]
mod path_properties {
    use std::path::{Component, Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        contains_glob_syntax, has_drive_letter_prefix, is_windows_absolute_path, normalize_pattern,
        normalize_relative_path_from, path_suffix_key, path_suffix_keys, percent_decode,
        rel_path_string, workspace_rel_path,
    };
    use crate::analyzer::ProjectFile;

    fn literal(value: &str) -> Just<String> {
        Just(value.to_string())
    }

    /// Percent-encodes every byte of `input`'s UTF-8 form as `%XX`.
    ///
    /// This is deliberately the maximal encoder rather than a URL-correct one:
    /// it is a total injection into the escape alphabet, so `percent_decode`
    /// must invert it for every string.
    fn percent_encode_all(input: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(input.len() * 3);
        for &byte in input.as_bytes() {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        out
    }

    /// One path segment, biased toward the shapes that break hand-rolled path
    /// parsers: dot segments, drive-letter lookalikes, percent escapes, and
    /// non-ASCII.
    fn path_token() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z]{1,3}",
            literal(""),
            literal("."),
            literal(".."),
            "[A-Za-z]:",
            literal("1:"),
            literal("a;"),
            literal("%2e%2e"),
            prop_oneof![
                literal("%"),
                literal("%z"),
                literal("%41"),
                literal("%FF%FE"),
            ],
            prop_oneof![
                literal("na\u{ef}ve"),
                literal("with space"),
                literal("~"),
                "[A-Za-z0-9_.%-]{0,4}",
            ],
        ]
    }

    /// A separator run: both separators, doubled and mixed.
    fn separator_token() -> impl Strategy<Value = String> {
        prop_oneof![
            literal("/"),
            literal("\\"),
            literal("//"),
            literal("\\\\"),
            literal("/\\"),
        ]
    }

    /// A leading anchor: roots, dot prefixes, drive letters, and UNC shapes.
    fn prefix_token() -> impl Strategy<Value = String> {
        prop_oneof![
            literal(""),
            literal("/"),
            literal("//"),
            literal("\\"),
            literal("\\\\"),
            literal("/C:/"),
            literal("\\\\server\\share\\"),
            literal("\\\\?\\C:\\"),
            prop_oneof![
                literal("./"),
                literal(".\\"),
                literal("../"),
                literal("..\\"),
            ],
            prop_oneof![
                literal("C:\\"),
                literal("c:/"),
                literal("C:"),
                literal("C:/"),
            ],
        ]
    }

    /// An adversarial path string: anchor, then segments joined by separator
    /// runs, with an optional trailing separator.
    fn adversarial_path() -> impl Strategy<Value = String> {
        (
            prefix_token(),
            prop::collection::vec((path_token(), separator_token()), 1..5),
            any::<bool>(),
        )
            .prop_map(|(prefix, parts, trailing)| {
                let last = parts.len() - 1;
                let mut out = prefix;
                for (index, (token, separator)) in parts.into_iter().enumerate() {
                    out.push_str(&token);
                    if index < last || trailing {
                        out.push_str(&separator);
                    }
                }
                out
            })
    }

    /// A segment that survives `Path::components` as a single `Normal`: it
    /// starts with a letter, so it is never `.`, `..`, empty, or a separator.
    fn safe_component() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9_.-]{0,4}"
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// `normalize_pattern` maps `\` to `/` and nothing else, so it removes
        /// every backslash, is idempotent, and preserves the character count.
        #[test]
        fn normalize_pattern_is_total_and_idempotent(
            input in prop_oneof![adversarial_path(), any::<String>()],
        ) {
            let once = normalize_pattern(&input);
            prop_assert!(!once.contains('\\'), "backslash survived in {once:?}");
            prop_assert_eq!(normalize_pattern(&once), once.clone());
            prop_assert_eq!(once.chars().count(), input.chars().count());
            prop_assert_eq!(
                once.chars().filter(|c| *c == '/').count(),
                input.chars().filter(|c| *c == '/' || *c == '\\').count(),
            );
        }



        /// The documented rejections. Note the leading-`/` trim happens first,
        /// so a root anchor is stripped rather than rejected; everything the
        /// trimmed string still spells as a parent, root, prefix, or nothing at
        /// all must yield `None`.
        #[test]
        fn workspace_rel_path_rejects_escapes(input in adversarial_path()) {
            let trimmed = normalize_pattern(&input).trim_start_matches('/').to_string();
            let result = workspace_rel_path(&input);

            if trimmed.is_empty() {
                prop_assert!(result.is_none(), "empty input accepted: {input:?}");
            }
            if has_drive_letter_prefix(&trimmed) {
                prop_assert!(result.is_none(), "drive-relative accepted: {input:?}");
            }
            if trimmed.split('/').any(|segment| segment == "..") {
                prop_assert!(result.is_none(), "parent segment accepted: {input:?}");
            }
            let non_normal = Path::new(&trimmed)
                .components()
                .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir));
            if non_normal {
                prop_assert!(result.is_none(), "non-normal component accepted: {input:?}");
            }
        }

        /// The accept direction: every spelling of the same benign relative
        /// path -- either separator, doubled separators, a `./` anchor, a
        /// leading root, a trailing separator -- normalizes to one `PathBuf`,
        /// and that `PathBuf` is a fixed point.
        ///
        /// This also keeps the rejection properties honest: without it a
        /// generator that only ever produced rejected input would still pass.
        #[test]
        fn workspace_rel_path_accepts_every_spelling_of_a_benign_path(
            components in prop::collection::vec(safe_component(), 1..6),
        ) {
            let expected: PathBuf = components.iter().collect();
            let spellings = [
                components.join("/"),
                components.join("\\"),
                components.join("//"),
                format!("./{}", components.join("/")),
                format!("/{}", components.join("/")),
                format!("{}/", components.join("/")),
                format!("\\{}\\", components.join("\\")),
            ];
            for spelling in spellings {
                prop_assert_eq!(
                    workspace_rel_path(&spelling),
                    Some(expected.clone()),
                    "spelling {:?}",
                    spelling,
                );
            }
            let spelled = expected.to_string_lossy().into_owned();
            prop_assert_eq!(workspace_rel_path(&spelled), Some(expected));
        }

        /// The security property: an accepted path is built only from `Normal`
        /// components, so joining it onto any root stays under that root.
        ///
        /// This is what forces the drive-letter test to run per component.
        /// `PathBuf::push` replaces the whole buffer when the pushed segment
        /// carries a drive prefix, so on Windows an input such as `./C:/x`
        /// would accumulate to the drive-relative `C:x` and escape the root.
        #[test]
        fn workspace_rel_path_accepts_only_normal_components(input in adversarial_path()) {
            if let Some(rel) = workspace_rel_path(&input) {
                prop_assert!(!rel.as_os_str().is_empty(), "empty accept for {input:?}");
                prop_assert!(rel.is_relative(), "absolute accept {rel:?} for {input:?}");
                for component in rel.components() {
                    prop_assert!(
                        matches!(component, Component::Normal(_)),
                        "non-normal component {component:?} in {rel:?} from {input:?}",
                    );
                }
                let root = PathBuf::from(if cfg!(windows) { "C:\\ws" } else { "/ws" });
                let joined = root.join(&rel);
                prop_assert!(
                    joined.starts_with(&root),
                    "{joined:?} escaped {root:?} via {input:?}",
                );
            }
        }

        /// Re-feeding an accepted path must yield the same path: the accepted
        /// form is the normal form.
        #[test]
        fn workspace_rel_path_is_idempotent(input in adversarial_path()) {
            if let Some(rel) = workspace_rel_path(&input) {
                let spelled = rel.to_string_lossy().into_owned();
                prop_assert!(
                    !has_drive_letter_prefix(&spelled),
                    "accepted {spelled:?} is drive-relative, from {input:?}",
                );
                prop_assert_eq!(
                    workspace_rel_path(&spelled),
                    Some(rel.clone()),
                    "not idempotent for {:?} -> {:?}",
                    input,
                    rel,
                );
            }
        }





        /// A drive letter, a colon, and either separator spell a Windows
        /// drive-absolute path whatever follows; any other third character, a
        /// non-letter drive, or a missing third character does not. The
        /// oracle is the spelling the generator built, not the predicate.
        #[test]
        fn is_windows_absolute_path_follows_the_spelling(
            drive in "[A-Za-z]",
            separator in prop_oneof![literal("/"), literal("\\")],
            tail in any::<String>(),
            not_separator in any::<char>().prop_filter("separator", |c| *c != '/' && *c != '\\'),
            not_a_drive in "[0-9 ._~-]",
        ) {
            let absolute = format!("{drive}:{separator}{tail}");
            let wrong_separator = format!("{drive}:{not_separator}{tail}");
            let wrong_drive = format!("{not_a_drive}:{separator}{tail}");
            let rooted = format!("{separator}{drive}:{separator}{tail}");
            let bare = format!("{drive}:");
            prop_assert!(is_windows_absolute_path(&absolute), "{absolute:?}");
            prop_assert!(!is_windows_absolute_path(&wrong_separator), "{wrong_separator:?}");
            prop_assert!(!is_windows_absolute_path(&wrong_drive), "{wrong_drive:?}");
            prop_assert!(!is_windows_absolute_path(&bare), "{bare:?}");
            prop_assert!(!is_windows_absolute_path(&rooted), "{rooted:?}");
            if is_windows_absolute_path(&tail) {
                prop_assert!(has_drive_letter_prefix(&tail), "absolute without drive: {tail:?}");
            }
        }

        /// A string drawn from an alphabet without `*`, `?`, `[` has no glob
        /// syntax; planting one metacharacter anywhere makes it glob syntax;
        /// and the predicate distributes over concatenation.
        #[test]
        fn contains_glob_syntax_tracks_planted_metacharacters(
            left in "[a-zA-Z0-9_./ \\\\{}!-]{0,8}",
            right in "[a-zA-Z0-9_./ \\\\{}!-]{0,8}",
            meta in prop_oneof![literal("*"), literal("?"), literal("[")],
            a in any::<String>(),
            b in any::<String>(),
        ) {
            let plain = format!("{left}{right}");
            let planted = format!("{left}{meta}{right}");
            let concatenated = format!("{a}{b}");
            prop_assert!(!contains_glob_syntax(&plain), "{plain:?}");
            prop_assert!(contains_glob_syntax(&planted), "{planted:?}");
            prop_assert_eq!(
                contains_glob_syntax(&concatenated),
                contains_glob_syntax(&a) || contains_glob_syntax(&b),
            );
        }

        /// `rel_path_string` is the slash-joined spelling of the relative path
        /// components, with no backslash, for any component names.
        #[test]
        fn rel_path_string_joins_components_with_slashes(
            components in prop::collection::vec(
                prop_oneof![safe_component(), literal("na\u{ef}ve.rs"), literal("with space")],
                1..6,
            ),
        ) {
            let rel: PathBuf = components.iter().collect();
            let file = ProjectFile::new(std::env::temp_dir(), rel);
            let rendered = rel_path_string(&file);
            prop_assert_eq!(&rendered, &components.join("/"));
            prop_assert!(!rendered.contains('\\'));
        }

        /// Sorts by `compare_rel_path_strings` must keep the exact order of
        /// the rendered strings, including names where component order and
        /// text order disagree (`a-b` sorts before `a/` as text).
        #[test]
        fn compare_rel_path_strings_matches_rendered_string_order(
            left in prop::collection::vec(
                prop_oneof![literal("a"), literal("a-b"), literal("a.b"), literal("na\u{ef}ve.rs"), safe_component()],
                1..4,
            ),
            right in prop::collection::vec(
                prop_oneof![literal("a"), literal("a-b"), literal("a.b"), literal("na\u{ef}ve.rs"), safe_component()],
                1..4,
            ),
        ) {
            let left = ProjectFile::new(std::env::temp_dir(), left.iter().collect::<PathBuf>());
            let right = ProjectFile::new(std::env::temp_dir(), right.iter().collect::<PathBuf>());
            prop_assert_eq!(
                super::compare_rel_path_strings(&left, &right),
                rel_path_string(&left).cmp(&rel_path_string(&right))
            );
        }

        /// `normalize_relative_path_from` against a stack-machine reference:
        /// names push, `.` is skipped, `..` pops and fails on an empty stack
        /// (the base counts as already on the stack, so `..` may consume it
        /// but not go past it). An accepted result is a fixed point when
        /// normalized again against the empty base.
        #[test]
        fn normalize_relative_path_from_matches_a_stack_reference(
            base in prop::collection::vec("[a-z]{1,2}", 0..4),
            tokens in prop::collection::vec(
                prop_oneof![
                    3 => "[a-z]{1,2}",
                    1 => literal("."),
                    2 => literal(".."),
                ],
                0..8,
            ),
        ) {
            let mut stack = base.clone();
            let mut escaped = false;
            for token in &tokens {
                match token.as_str() {
                    "." => {}
                    ".." => {
                        if stack.pop().is_none() {
                            escaped = true;
                            break;
                        }
                    }
                    name => stack.push(name.to_string()),
                }
            }
            let expected = (!escaped).then(|| stack.iter().collect::<PathBuf>());

            let base_path: PathBuf = base.iter().collect();
            let path: PathBuf = tokens.iter().collect();
            let actual = normalize_relative_path_from(&base_path, &path);
            prop_assert_eq!(&actual, &expected, "base {:?} path {:?}", base_path, path);
            if let Some(result) = actual {
                prop_assert_eq!(
                    normalize_relative_path_from(Path::new(""), &result),
                    Some(result.clone()),
                );
            }
        }

        /// Structure of the keys for any path: non-empty, strictly shortening,
        /// and each a component-boundary suffix of the one before it.
        #[test]
        fn path_suffix_keys_are_ordered_component_suffixes(input in adversarial_path()) {
            let path = PathBuf::from(&input);
            let keys = path_suffix_keys(&path);
            let key = path_suffix_key(&path);
            prop_assert_eq!(keys.is_empty(), key.is_none());
            prop_assert_eq!(keys.first().cloned(), key);

            let normal_count = path
                .components()
                .filter(|component| matches!(component, Component::Normal(_)))
                .count();
            prop_assert_eq!(keys.len(), normal_count);

            for window in keys.windows(2) {
                let (longer, shorter) = (&window[0], &window[1]);
                prop_assert!(!shorter.is_empty(), "empty key in {keys:?}");
                prop_assert!(longer.len() > shorter.len(), "not shortening: {keys:?}");
                prop_assert!(longer.ends_with(shorter.as_str()), "not a suffix: {keys:?}");
                let boundary = longer.len() - shorter.len() - 1;
                prop_assert_eq!(
                    longer.as_bytes()[boundary],
                    b'/',
                    "suffix does not start at a component boundary: {:?}",
                    keys,
                );
            }
            if let Some(last) = keys.last() {
                let expected = path
                    .components()
                    .filter_map(|component| match component {
                        Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .next_back()
                    .expect("a suffix key exists only when a Normal component exists");
                prop_assert!(!last.is_empty(), "empty final key in {keys:?}");
                prop_assert_eq!(
                    last,
                    &expected,
                    "final key is not the final component: {:?}",
                    keys,
                );
            }
        }

        /// Totality: arbitrary text, including truncated and invalid escapes,
        /// decodes without panicking and never grows.
        #[test]
        fn percent_decode_is_total(
            input in prop_oneof![
                any::<String>(),
                adversarial_path(),
                "[%a-fA-F0-9zZ]{0,12}",
            ],
        ) {
            let decoded = percent_decode(&input);
            // Every output byte comes from one input byte or from a three-byte
            // escape, and lossy replacement of an escaped invalid byte costs at
            // most the three bytes that escape occupied.
            prop_assert!(
                decoded.len() <= input.len(),
                "{decoded:?} is longer than {input:?}",
            );
        }



        /// The decoder inverts a total `%XX` encoding of every byte, for any
        /// Unicode string.
        #[test]
        fn percent_decode_inverts_full_encoding(input in any::<String>()) {
            let encoded = percent_encode_all(&input);
            prop_assert_eq!(encoded.len(), input.len() * 3);
            prop_assert_eq!(percent_decode(&encoded), input);
        }
    }
}

/// Whether this process may run the file at `path`, as `exec` decides. On
/// Unix this asks `access(X_OK)`, which honours this process's user and
/// groups, ACLs and `noexec` mounts: an execute bit for some other user is
/// not enough. Callers check that `path` is a regular file first, because
/// `X_OK` on a directory means search permission.
#[cfg(unix)]
pub fn may_execute(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let path =
        std::ffi::CString::new(path.as_os_str().as_bytes()).expect("a Unix path holds no NUL byte");
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
}

/// Whether this process may run the file at `path`. Windows decides by the
/// file's extension, which the caller's file name already fixes, so every
/// regular file qualifies.
#[cfg(not(unix))]
pub fn may_execute(_path: &Path) -> bool {
    true
}

#[cfg(test)]
mod exact_key_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: live workspace paths require exact portable keys"
    )]
    fn exact_keys_reject_ambiguous_paths() {
        assert_eq!(
            exact_rel_path_key(Path::new("a/b.py")).as_deref(),
            Some("a/b.py")
        );
        for path in ["", "../a", "/a", "a/./b", "a//b"] {
            assert_eq!(exact_rel_path_key(Path::new(path)), None, "{path:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(exact_rel_path_key(Path::new("a\\b.py")), None);
            assert_eq!(
                exact_rel_path_key(Path::new(std::ffi::OsStr::from_bytes(b"a\xff"))),
                None
            );
        }
    }
}
