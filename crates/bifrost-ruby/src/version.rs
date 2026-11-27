//! RubyGems version ordering and `Gem::Requirement` range grammar,
//! independent of dependency acquisition and query syntax.
//!
//! Parsing and exact-version matching are pure: they read no row, workspace or
//! store. Row selection belongs to the evidence consumers.

/// Gem rows from Gemfiles, gemspecs and lockfiles.
pub const RUBYGEMS_ECOSYSTEM: &str = "rubygems";
/// Ruby runtime rows; the package is always `ruby`.
pub const RUBY_TOOLCHAIN_ECOSYSTEM: &str = "ruby-toolchain";

/// A RubyGems version in `Gem::Version` order. Segments are runs of digits
/// or of letters; a letter segment makes the version a prerelease and sorts
/// below any number, so `8.1.0.beta1 < 8.1.0`. Trailing zeros of the release
/// and of the prerelease part do not count, so `1.0 == 1.0.0`.
#[derive(Debug, Clone)]
pub struct GemVersion {
    segments: Vec<GemSegment>,
    canonical: Vec<GemSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GemSegment {
    Number(u64),
    Text(String),
}

impl GemSegment {
    fn order(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => left.cmp(right),
            (Self::Text(left), Self::Text(right)) => left.cmp(right),
            (Self::Text(_), Self::Number(_)) => Ordering::Less,
            (Self::Number(_), Self::Text(_)) => Ordering::Greater,
        }
    }
}

impl GemVersion {
    /// Accepts what `Gem::Version.correct?` accepts; a `-` starts a
    /// prerelease, as RubyGems reads it as `.pre.`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not a RubyGems version");
        let text = text.trim();
        let (release, prerelease) = text
            .split_once('-')
            .map_or((text, None), |(release, prerelease)| {
                (release, Some(prerelease))
            });
        let alphanumeric = |part: &str, extra: Option<char>| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || extra == Some(c))
        };
        let mut parts = release.split('.');
        let first = parts.next().expect("split yields one part");
        if first.is_empty() || !first.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        if !parts.all(|part| alphanumeric(part, None))
            || prerelease.is_some_and(|prerelease| {
                !prerelease
                    .split('.')
                    .all(|part| alphanumeric(part, Some('-')))
            })
        {
            return Err(invalid());
        }
        let normalized = text.replace('-', ".pre.");
        let mut segments = Vec::new();
        let mut rest = normalized.as_str();
        while let Some(start) = rest.find(|c: char| c.is_ascii_alphanumeric()) {
            rest = &rest[start..];
            let digits = rest.starts_with(|c: char| c.is_ascii_digit());
            let length = rest
                .find(|c: char| {
                    !(if digits {
                        c.is_ascii_digit()
                    } else {
                        c.is_ascii_alphabetic()
                    })
                })
                .unwrap_or(rest.len());
            let segment = &rest[..length];
            segments.push(if digits {
                GemSegment::Number(segment.parse().map_err(|_| invalid())?)
            } else {
                GemSegment::Text(segment.to_owned())
            });
            rest = &rest[length..];
        }
        let split = segments
            .iter()
            .position(|segment| matches!(segment, GemSegment::Text(_)))
            .unwrap_or(segments.len());
        let trim = |part: &[GemSegment]| {
            let length = part
                .iter()
                .rposition(|segment| *segment != GemSegment::Number(0))
                .map_or(0, |index| index + 1);
            part[..length].to_vec()
        };
        let mut canonical = trim(&segments[..split]);
        canonical.extend(trim(&segments[split..]));
        Ok(Self {
            segments,
            canonical,
        })
    }

    /// The semver activation coordinate for this version (#10011). The first
    /// three release segments are major, minor and patch, missing ones zero.
    /// Later release segments, such as the `1` of Rails `7.0.8.1`, are below
    /// semver's resolution and become build metadata, which requirements
    /// ignore: a pack requirement reads `7.0.8.1` as `7.0.8`, as the JDK
    /// coordinate reads a fourth JDK component. Prerelease segments become
    /// semver prerelease identifiers, so `8.1.0.beta1` is `8.1.0-beta.1`.
    /// Trailing zeros do not count, matching `Gem::Version` equality.
    pub fn coordinate_version(&self) -> semver::Version {
        let split = self
            .canonical
            .iter()
            .position(|segment| matches!(segment, GemSegment::Text(_)))
            .unwrap_or(self.canonical.len());
        let (release, prerelease) = self.canonical.split_at(split);
        let number = |segment: &GemSegment| match segment {
            GemSegment::Number(number) => *number,
            GemSegment::Text(_) => unreachable!("release segments are numbers"),
        };
        let component = |index: usize| release.get(index).map_or(0, number);
        let join = |segments: &[GemSegment]| {
            segments
                .iter()
                .map(|segment| match segment {
                    GemSegment::Number(number) => number.to_string(),
                    GemSegment::Text(text) => text.clone(),
                })
                .collect::<Vec<_>>()
                .join(".")
        };
        let mut version = semver::Version::new(component(0), component(1), component(2));
        if !prerelease.is_empty() {
            version.pre = semver::Prerelease::new(&join(prerelease))
                .expect("RubyGems prerelease segments are semver identifiers");
        }
        if release.len() > 3 {
            version.build = semver::BuildMetadata::new(&join(&release[3..]))
                .expect("numeric release segments are semver build identifiers");
        }
        version
    }

    /// `Gem::Version#release`: the version without its prerelease part.
    fn release(&self) -> Self {
        let split = self
            .segments
            .iter()
            .position(|segment| matches!(segment, GemSegment::Text(_)))
            .unwrap_or(self.segments.len());
        Self::from_segments(self.segments[..split].to_vec())
    }

    /// `Gem::Version#bump`: the upper bound of `~>`. `2.2` and `2.2.0.rc1`
    /// bump to `3` and `2.3`.
    fn bump(&self) -> Self {
        let mut segments = self.release().segments;
        if segments.len() > 1 {
            segments.pop();
        }
        match segments.last_mut() {
            Some(GemSegment::Number(last)) => *last += 1,
            _ => unreachable!("a release begins with a number"),
        }
        Self::from_segments(segments)
    }

    fn from_segments(segments: Vec<GemSegment>) -> Self {
        let text = segments
            .iter()
            .map(|segment| match segment {
                GemSegment::Number(number) => number.to_string(),
                GemSegment::Text(text) => text.clone(),
            })
            .collect::<Vec<_>>()
            .join(".");
        Self::parse(&text).expect("segments of a version form a version")
    }
}

impl PartialEq for GemVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for GemVersion {}

impl Ord for GemVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let zero = GemSegment::Number(0);
        let length = self.canonical.len().max(other.canonical.len());
        (0..length)
            .map(|index| {
                let left = self.canonical.get(index).unwrap_or(&zero);
                let right = other.canonical.get(index).unwrap_or(&zero);
                left.order(right)
            })
            .find(|ordering| ordering.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    }
}

impl PartialOrd for GemVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GemOperator {
    Equal,
    NotEqual,
    Greater,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    /// `~>`: at least the version, below its bump.
    Pessimistic,
}

/// An authored affected-version range in `Gem::Requirement` syntax for
/// `rubygems` or `ruby-toolchain`: comma- or whitespace-joined requirements
/// (`>= 2.0, < 2.2.22`, `~> 2.2.0`, `< 2.2.22`) and `||`-joined alternatives,
/// as an advisory's list of vulnerable ranges reads. Each requirement keeps
/// RubyGems semantics: prereleases order below their release and match
/// ordinary bounds, and `~> 2.2` admits `2.9` but not `3.0.0.beta1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RubyVersionRange {
    ecosystem: &'static str,
    alternatives: Vec<Vec<(GemOperator, GemVersion)>>,
}

impl RubyVersionRange {
    pub fn parse(ecosystem: &str, text: &str) -> Result<Self, String> {
        let ecosystem = match ecosystem {
            RUBYGEMS_ECOSYSTEM => RUBYGEMS_ECOSYSTEM,
            RUBY_TOOLCHAIN_ECOSYSTEM => RUBY_TOOLCHAIN_ECOSYSTEM,
            _ => unreachable!("{ecosystem} is not a Ruby version ecosystem"),
        };
        let alternatives = text
            .split("||")
            .map(parse_requirements)
            .collect::<Result<_, String>>()?;
        Ok(Self {
            ecosystem,
            alternatives,
        })
    }

    fn admits(&self, version: &GemVersion) -> bool {
        self.alternatives.iter().any(|requirements| {
            requirements.iter().all(|(operator, bound)| match operator {
                GemOperator::Equal => version == bound,
                GemOperator::NotEqual => version != bound,
                GemOperator::Greater => version > bound,
                GemOperator::Less => version < bound,
                GemOperator::GreaterOrEqual => version >= bound,
                GemOperator::LessOrEqual => version <= bound,
                GemOperator::Pessimistic => version >= bound && version.release() < bound.bump(),
            })
        })
    }
}

fn parse_requirements(text: &str) -> Result<Vec<(GemOperator, GemVersion)>, String> {
    const OPERATORS: [(&str, GemOperator); 7] = [
        ("~>", GemOperator::Pessimistic),
        (">=", GemOperator::GreaterOrEqual),
        ("<=", GemOperator::LessOrEqual),
        ("!=", GemOperator::NotEqual),
        (">", GemOperator::Greater),
        ("<", GemOperator::Less),
        ("=", GemOperator::Equal),
    ];
    let separator = |c: char| c == ',' || c.is_whitespace();
    let mut requirements = Vec::new();
    let mut rest = text.trim_start_matches(separator);
    while !rest.is_empty() {
        let (operator, after) = OPERATORS
            .iter()
            .find_map(|(spelling, operator)| {
                rest.strip_prefix(spelling).map(|after| (*operator, after))
            })
            .unwrap_or((GemOperator::Equal, rest));
        let after = after.trim_start();
        let length = after.find(separator).unwrap_or(after.len());
        if length == 0 {
            return Err(format!("{text:?} has a requirement with no version"));
        }
        let version = GemVersion::parse(&after[..length])?;
        requirements.push((operator, version));
        rest = after[length..].trim_start_matches(separator);
    }
    if requirements.is_empty() {
        return Err("an empty RubyGems requirement alternative".to_owned());
    }
    Ok(requirements)
}

impl RubyVersionRange {
    /// The Ruby ecosystem this range was parsed for.
    pub fn ecosystem(&self) -> &'static str {
        self.ecosystem
    }

    /// Whether a row of this range's ecosystem whose conditions are
    /// `(kind, value)` pairs names a comparable selected version. A gem locked
    /// from a `GIT` or `PATH` source need not be the released gem of that
    /// version, so a `rubygems` row needs the `gem` source kind.
    pub fn row_selects_version<'a>(
        &self,
        conditions: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> bool {
        self.ecosystem != RUBYGEMS_ECOSYSTEM
            || conditions
                .into_iter()
                .any(|condition| condition == ("bundler.source_kind", "gem"))
    }

    /// Whether the recorded exact version text is in this range.
    pub fn matches_exact(&self, version: &str) -> Result<bool, String> {
        GemVersion::parse(version).map(|version| self.admits(&version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> GemVersion {
        GemVersion::parse(text).unwrap()
    }

    fn admits(range: &str, candidate: &str) -> bool {
        RubyVersionRange::parse(RUBYGEMS_ECOSYSTEM, range)
            .unwrap()
            .admits(&version(candidate))
    }

    /// RubyGems ordering and requirement operators, checked against the
    /// answers `Gem::Version#<=>` and `Gem::Requirement#satisfied_by?` give.
    #[test]
    fn rubygems_versions_and_requirements_follow_gem_semantics() {
        for (lower, higher) in [
            ("8.1.0.beta1", "8.1.0"),
            ("8.1.0.beta1", "8.1.0.beta2"),
            ("8.1.0.beta2", "8.1.0.rc1"),
            ("1.0.a", "1.0.b"),
            ("1.0.0-rc1", "1.0.0"),
            ("1.9", "1.10"),
            ("2.2.21", "2.2.22"),
        ] {
            assert!(version(lower) < version(higher), "{lower} < {higher}");
        }
        assert_eq!(version("1.0"), version("1.0.0"));
        assert_eq!(version("1.0.a"), version("1.0.0.a"));
        assert_eq!(version("1.0.0-rc1"), version("1.0.0.pre.rc1"));
        for invalid in ["", "v1.0", "1..0", "1.0 2", "junk"] {
            assert!(GemVersion::parse(invalid).is_err(), "{invalid:?}");
        }
        for (gem, coordinate) in [
            ("7.0.8.1", "7.0.8+1"),
            ("7.0.8.0", "7.0.8"),
            ("1.2", "1.2.0"),
            ("8.1.0.beta1", "8.1.0-beta.1"),
            ("1.0.0-rc1", "1.0.0-pre.rc.1"),
            ("2.0.0.1.rc2", "2.0.0-rc.2+1"),
        ] {
            assert_eq!(version(gem).coordinate_version().to_string(), coordinate);
        }
        assert!(admits("< 2.2.22", "2.2.21"));
        assert!(!admits("< 2.2.22", "2.2.22"));
        assert!(admits("<2.2.22", "2.2.22.rc1"));
        assert!(admits(">= 2.0, < 2.2.22", "2.1"));
        assert!(admits(">=2.0 <2.2.22", "2.1"));
        assert!(!admits(">= 2.0, < 2.2.22", "1.9"));
        assert!(admits("~> 2.2", "2.9.1"));
        assert!(!admits("~> 2.2", "3.0.0.beta1"));
        assert!(!admits("~> 2.2", "2.2.0.rc1"));
        assert!(admits("~> 2.2.0", "2.2.21"));
        assert!(!admits("~> 2.2.0", "2.3.0"));
        assert!(admits("~> 2.2.0.rc1", "2.2.0"));
        assert!(admits("< 1.0 || ~> 2.2.0", "0.9"));
        assert!(admits("!= 1.2.3", "1.2.4"));
        assert!(admits("2.2.21", "2.2.21.0"));
        for invalid in ["", "<", "< 1.0 ||", ">= x"] {
            assert!(
                RubyVersionRange::parse(RUBYGEMS_ECOSYSTEM, invalid).is_err(),
                "{invalid:?}"
            );
        }
    }
}
