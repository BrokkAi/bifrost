use std::path::{Component, Path, PathBuf};

/// Append one normal component literally.
///
/// `PathBuf::push` reparses what it is given: on Windows a component that
/// starts with a drive-shaped prefix but has no root, such as `a:b.db`,
/// replaces the whole buffer. Lexical normalizers must preserve every
/// component instead, including names Win32 cannot represent, because those
/// spellings still decide namespace questions before any filesystem probe.
pub fn push_literal_component(path: &mut PathBuf, component: &std::ffi::OsStr) {
    let ends_with_separator = path
        .as_os_str()
        .as_encoded_bytes()
        .last()
        .is_some_and(|byte| *byte == b'/' || (cfg!(windows) && *byte == b'\\'));
    if !path.as_os_str().is_empty() && !ends_with_separator {
        path.as_mut_os_string().push(std::path::MAIN_SEPARATOR_STR);
    }
    path.as_mut_os_string().push(component);
}

/// Lexically normalize a path while preserving its absolute/relative form.
///
/// On Windows, ordinary and verbatim disk/UNC prefixes collapse to the same
/// spelling so canonicalized roots and user-provided roots share one identity.
pub trait NormalizePath {
    fn normalize(self) -> PathBuf;
}

impl NormalizePath for PathBuf {
    fn normalize(self) -> PathBuf {
        let mut normalized = PathBuf::new();
        for component in self.components() {
            match component {
                #[cfg(windows)]
                std::path::Component::Prefix(prefix) => {
                    push_normalized_windows_prefix(&mut normalized, prefix);
                }
                #[cfg(not(windows))]
                std::path::Component::Prefix(_) => {
                    unreachable!("a non-Windows path has no prefix component")
                }
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                std::path::Component::RootDir => normalized.push(component.as_os_str()),
                std::path::Component::Normal(name) => {
                    push_literal_component(&mut normalized, name);
                }
            }
        }
        normalized
    }
}

/// Whether `canonical`, the canonicalized form of `path`, names the location
/// that `path` spells, so that `path` resolves through no symlink.
///
/// Spelling alone does not count as a difference: on Windows, canonicalizing
/// returns a verbatim (`\\?\`) path with `\` separators, while a configured
/// path joined from `a/b` keeps its `/`. A `..` component counts as a
/// difference even when the lexical result matches, because the component it
/// cancels may be a symlink.
pub fn is_canonical_spelling(path: &Path, canonical: &Path) -> bool {
    !path
        .components()
        .any(|component| component == Component::ParentDir)
        && path.to_path_buf().normalize() == canonical.to_path_buf().normalize()
}

#[cfg(windows)]
fn push_normalized_windows_prefix(
    normalized: &mut PathBuf,
    prefix: std::path::PrefixComponent<'_>,
) {
    use std::path::Prefix;

    match prefix.kind() {
        Prefix::VerbatimDisk(drive) | Prefix::Disk(drive) => {
            normalized.push(format!("{}:", drive as char));
        }
        Prefix::VerbatimUNC(server, share) | Prefix::UNC(server, share) => {
            normalized.push(format!(
                r"\\{}\{}",
                server.to_string_lossy(),
                share.to_string_lossy()
            ));
        }
        Prefix::Verbatim(_) | Prefix::DeviceNS(_) => {
            normalized.push(prefix.as_os_str());
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn assert_verbatim_path_normalizes_to_ordinary(ordinary: &str, verbatim: &str) {
        assert_eq!(
            PathBuf::from(ordinary).normalize(),
            PathBuf::from(verbatim).normalize()
        );
    }

    #[test]
    fn normalizes_verbatim_and_ordinary_disk_roots_equally() {
        assert_verbatim_path_normalizes_to_ordinary(
            r"C:\Users\runner\repo",
            r"\\?\C:\Users\runner\repo",
        );
    }

    #[test]
    fn normalizes_verbatim_and_ordinary_unc_roots_equally() {
        assert_verbatim_path_normalizes_to_ordinary(
            r"\\server\share\repo",
            r"\\?\UNC\server\share\repo",
        );
    }
}

#[cfg(all(test, unix))]
mod unix_path_identity_tests {
    use super::*;
    use crate::analyzer::ProjectFile;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: trailing backslash is a literal Unix path component"
    )]
    fn trailing_backslash_component_is_not_separator() {
        let nested = PathBuf::from("a\\/b.py");
        assert_eq!(nested.clone().normalize(), nested);
        let root = Path::new("/workspace");
        assert_ne!(
            ProjectFile::new(root, &nested).rel_path(),
            ProjectFile::new(root, "a\\b.py").rel_path()
        );
    }
}
