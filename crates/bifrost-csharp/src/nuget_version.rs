//! NuGet version ordering and affected-range grammar, independent of
//! dependency acquisition and query syntax.
//!
//! The version-range parser, the NuGet version order and the exact-version
//! match are pure: they read no row, workspace or store. Row selection belongs
//! to the evidence consumers.

use std::cmp::Ordering;

use brokk_bifrost_core::analyzer::version_range::{
    VersionComparator, parse_version_comparators, parse_version_interval, version_bounds_admit,
};

/// Package rows read from NuGet manifests, lock files and restore assets.
pub const NUGET_ECOSYSTEM: &str = "nuget";

/// A NuGet version: up to four numeric parts, then an optional dot-separated
/// prerelease. Build metadata does not take part in ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NugetVersion {
    release: [u64; 4],
    prerelease: Vec<PrereleaseLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseLabel {
    Numeric(u64),
    Text(String),
}

impl NugetVersion {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let without_metadata = text.split_once('+').map_or(text, |(version, _)| version);
        let (release, prerelease) = without_metadata
            .split_once('-')
            .map_or((without_metadata, None), |(release, pre)| {
                (release, Some(pre))
            });
        let parts = release.split('.').collect::<Vec<_>>();
        if parts.is_empty() || parts.len() > 4 {
            return Err(format!("{text:?} is not a NuGet version"));
        }
        let mut numbers = [0; 4];
        for (slot, part) in numbers.iter_mut().zip(&parts) {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("{text:?} is not a NuGet version"));
            }
            *slot = part
                .parse()
                .map_err(|_| format!("{text:?} has an out-of-range version part"))?;
        }
        let prerelease = match prerelease {
            None => Vec::new(),
            Some(labels) => labels
                .split('.')
                .map(|label| {
                    if label.is_empty()
                        || !label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    {
                        Err(format!("{text:?} has an invalid prerelease label"))
                    } else if label.bytes().all(|byte| byte.is_ascii_digit()) {
                        label
                            .parse()
                            .map(PrereleaseLabel::Numeric)
                            .map_err(|_| format!("{text:?} has an out-of-range prerelease label"))
                    } else {
                        Ok(PrereleaseLabel::Text(label.to_owned()))
                    }
                })
                .collect::<Result<_, _>>()?,
        };
        Ok(Self {
            release: numbers,
            prerelease,
        })
    }
}

impl Ord for NugetVersion {
    /// NuGet's `VersionComparer.Default`: release parts, then a release above
    /// any prerelease, then labels pairwise, numeric below alphanumeric and
    /// alphanumeric case-insensitive; a shorter equal prefix sorts first.
    fn cmp(&self, other: &Self) -> Ordering {
        self.release.cmp(&other.release).then_with(|| {
            match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (left, right) in self.prerelease.iter().zip(&other.prerelease) {
                        let ordering = match (left, right) {
                            (PrereleaseLabel::Numeric(left), PrereleaseLabel::Numeric(right)) => {
                                left.cmp(right)
                            }
                            (PrereleaseLabel::Numeric(_), PrereleaseLabel::Text(_)) => {
                                Ordering::Less
                            }
                            (PrereleaseLabel::Text(_), PrereleaseLabel::Numeric(_)) => {
                                Ordering::Greater
                            }
                            (PrereleaseLabel::Text(left), PrereleaseLabel::Text(right)) => {
                                left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase())
                            }
                        };
                        if ordering != Ordering::Equal {
                            return ordering;
                        }
                    }
                    self.prerelease.len().cmp(&other.prerelease.len())
                }
            }
        })
    }
}

impl PartialOrd for NugetVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// An authored affected-version range over NuGet versions. Alternatives are
/// joined by `||`; each is NuGet interval notation (`[1.0,2.0)`, `[1.2.3]`,
/// `(,1.0]`), a bare NuGet minimum (`1.0`), or whitespace-joined comparators
/// (`>=1.0 <1.11.0`). Floating versions name a restore policy, not a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NugetVersionRange {
    alternatives: Vec<Vec<(VersionComparator, NugetVersion)>>,
}

impl NugetVersionRange {
    pub fn parse(text: &str) -> Result<Self, String> {
        let alternatives = text
            .split("||")
            .map(|alternative| {
                let alternative = alternative.trim();
                if alternative.contains('*') {
                    return Err(format!(
                        "{alternative:?} is a floating version, not a version range"
                    ));
                }
                let bounds = if alternative.starts_with(['[', '(']) {
                    parse_version_interval(alternative, NugetVersion::parse)?
                } else {
                    comparators(alternative)?
                };
                if bounds.is_empty() {
                    return Err("an empty NuGet version range alternative".into());
                }
                Ok(bounds)
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self { alternatives })
    }

    pub fn matches(&self, version: &NugetVersion) -> bool {
        version_bounds_admit(&self.alternatives, version)
    }
}

fn comparators(text: &str) -> Result<Vec<(VersionComparator, NugetVersion)>, String> {
    let tokens = text.split_whitespace().collect::<Vec<_>>();
    if let [token] = tokens.as_slice()
        && token.starts_with(|first: char| first.is_ascii_digit())
    {
        // NuGet reads a bare version as an inclusive minimum.
        return Ok(vec![(
            VersionComparator::GreaterOrEqual,
            NugetVersion::parse(token)?,
        )]);
    }
    parse_version_comparators(text, NugetVersion::parse)
}

impl NugetVersionRange {
    /// Whether the recorded exact version text is in this range.
    pub fn matches_exact(&self, version: &str) -> Result<bool, String> {
        NugetVersion::parse(version).map(|version| self.matches(&version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nuget_ordering_matches_version_comparer() {
        // NuGet's documented order, including four-part and mixed labels.
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-BETA",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.0.1",
            "1.0.1",
            "1.11.0-preview.1",
            "1.11.0",
        ];
        for pair in ordered.windows(2) {
            let (left, right) = (
                NugetVersion::parse(pair[0]).unwrap(),
                NugetVersion::parse(pair[1]).unwrap(),
            );
            assert!(left < right, "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(
            NugetVersion::parse("1.0").unwrap(),
            NugetVersion::parse("1.0.0.0+build").unwrap()
        );
        assert_eq!(
            NugetVersion::parse("1.0.0-Beta")
                .unwrap()
                .cmp(&NugetVersion::parse("1.0.0-beta").unwrap()),
            Ordering::Equal
        );
    }

    #[test]
    fn nuget_ranges_accept_interval_and_comparator_notation() {
        let cases = [
            ("<1.11.0", "1.11.0-beta", true),
            ("<1.11.0", "1.11.0", false),
            ("[1.0,2.0)", "2.0.0-rc.1", true),
            ("[1.0,2.0)", "2.0", false),
            ("(1.0,2.0]", "1.0", false),
            ("(,1.0]", "1.0.0", true),
            ("[1.2.3]", "1.2.3.0", true),
            ("[1.2.3]", "1.2.4", false),
            ("1.2", "1.2.0", true),
            ("1.2", "1.1.9", false),
            (">= 1.2.0 <1.5.51", "1.5.50", true),
            ("<1.0 || >=2.0", "1.5", false),
            ("<1.0 || >=2.0", "2.1", true),
        ];
        for (range, version, expected) in cases {
            let range_value = NugetVersionRange::parse(range).unwrap();
            assert_eq!(
                range_value.matches(&NugetVersion::parse(version).unwrap()),
                expected,
                "{version} in {range}"
            );
        }
        for invalid in [
            "1.*",
            "(1.0)",
            "[2.0,1.0]",
            "[,]",
            "~1.0",
            "1.0 2.0",
            "[1.0,2.0",
            "",
        ] {
            assert!(NugetVersionRange::parse(invalid).is_err(), "{invalid}");
        }
    }
}
