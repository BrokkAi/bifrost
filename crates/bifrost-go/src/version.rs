//! Go module and toolchain version ordering and affected-range grammar,
//! independent of dependency acquisition and query syntax.
//!
//! Parsing and exact-version matching are pure: they read no row, workspace or
//! store. Row selection belongs to the evidence consumers.

use brokk_bifrost_core::analyzer::version_range::{
    VersionComparator, parse_version_comparators, version_bounds_admit,
};

/// Module dependency rows: `require`, `replace`, `exclude`, `go.sum` and
/// `vendor/modules.txt` entries.
pub const GO_MODULE_ECOSYSTEM: &str = "go-module";
/// Toolchain rows: the `go` and `toolchain` directives of go.mod and go.work.
pub const GO_TOOLCHAIN_ECOSYSTEM: &str = "go-toolchain";

/// A version in one Go ecosystem's own ordering. A range only ever compares
/// versions of the ecosystem it was parsed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoVersion {
    /// Semantic version precedence; build metadata (`+incompatible`) is
    /// ignored and pseudo-versions order as the prereleases they are.
    Module(semver::Version),
    Toolchain(GoToolchainVersion),
}

/// A Go release version in `go/version` order: `1.21` (the language
/// version) < `1.21rc1` < `1.21.0` < `1.21.1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GoToolchainVersion {
    major: u64,
    minor: Option<u64>,
    patch: Option<u64>,
    prerelease: Option<(GoPrereleaseKind, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GoPrereleaseKind {
    Alpha,
    Beta,
    Rc,
}

impl GoVersion {
    pub fn parse(ecosystem: &str, text: &str) -> Result<Self, String> {
        match ecosystem {
            GO_MODULE_ECOSYSTEM => semver::Version::parse(text.strip_prefix('v').unwrap_or(text))
                .map(Self::Module)
                .map_err(|error| format!("{text:?} is not a Go module version: {error}")),
            GO_TOOLCHAIN_ECOSYSTEM => GoToolchainVersion::parse(text).map(Self::Toolchain),
            _ => unreachable!("{ecosystem} is not a Go version ecosystem"),
        }
    }
}

impl GoToolchainVersion {
    /// Accepts the `go1.21.0` spelling of a toolchain name as well.
    pub fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not a Go release version");
        let number = |part: &str| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            part.parse::<u64>().map_err(|_| invalid())
        };
        let version = text.strip_prefix("go").unwrap_or(text);
        let mut parts = version.split('.');
        let major = number(parts.next().expect("split yields one part"))?;
        let Some(minor) = parts.next() else {
            return Ok(Self {
                major,
                minor: None,
                patch: None,
                prerelease: None,
            });
        };
        let patch = parts.next().map(number).transpose()?;
        if parts.next().is_some() {
            return Err(invalid());
        }
        let prerelease = [
            ("alpha", GoPrereleaseKind::Alpha),
            ("beta", GoPrereleaseKind::Beta),
            ("rc", GoPrereleaseKind::Rc),
        ]
        .into_iter()
        .find_map(|(label, kind)| {
            minor
                .split_once(label)
                .map(|(minor, number)| (minor, kind, number))
        });
        let (minor, prerelease) = match prerelease {
            // Go publishes prereleases only before the first patch release.
            Some(_) if patch.is_some() => return Err(invalid()),
            Some((minor, kind, ordinal)) => (minor, Some((kind, number(ordinal)?))),
            None => (minor, None),
        };
        Ok(Self {
            major,
            minor: Some(number(minor)?),
            patch,
            prerelease,
        })
    }
}

impl Ord for GoVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Module(left), Self::Module(right)) => left.cmp_precedence(right),
            (Self::Toolchain(left), Self::Toolchain(right)) => left.cmp(right),
            _ => unreachable!("Go versions of different ecosystems are never compared"),
        }
    }
}

impl PartialOrd for GoVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// An authored affected-version range for one Go ecosystem: `||`-joined
/// alternatives of whitespace-joined comparators (`>=1.24.0 <1.24.4`).
/// Semver's VersionReq is deliberately not used: its implicit prerelease
/// exclusion would lose Go pseudo-versions inside an affected range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoVersionRange {
    ecosystem: &'static str,
    alternatives: Vec<Vec<(VersionComparator, GoVersion)>>,
}

impl GoVersionRange {
    pub fn parse(ecosystem: &str, text: &str) -> Result<Self, String> {
        let ecosystem = match ecosystem {
            GO_MODULE_ECOSYSTEM => GO_MODULE_ECOSYSTEM,
            GO_TOOLCHAIN_ECOSYSTEM => GO_TOOLCHAIN_ECOSYSTEM,
            _ => unreachable!("{ecosystem} is not a Go version ecosystem"),
        };
        let alternatives = text
            .split("||")
            .map(|alternative| {
                let bounds = parse_version_comparators(alternative, |version| {
                    GoVersion::parse(ecosystem, version)
                })?;
                if bounds.is_empty() {
                    return Err("an empty Go version range alternative".to_owned());
                }
                Ok(bounds)
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            ecosystem,
            alternatives,
        })
    }
}

impl GoVersionRange {
    /// The Go ecosystem this range was parsed for; it only compares versions
    /// of that ecosystem.
    pub fn ecosystem(&self) -> &'static str {
        self.ecosystem
    }

    /// Whether a row of this range's ecosystem with this `package` and `source`
    /// names a selected version. A `go-module` row does only when its source
    /// names its own package (not a replacement, exclusion or vendor
    /// snapshot); toolchain rows always do.
    pub fn row_selects_version(&self, package: &str, source: Option<&str>) -> bool {
        self.ecosystem != GO_MODULE_ECOSYSTEM
            || source.and_then(|source| source.strip_prefix("module:")) == Some(package)
    }

    /// Whether the recorded exact version text is in this range.
    pub fn matches_exact(&self, version: &str) -> Result<bool, String> {
        GoVersion::parse(self.ecosystem, version)
            .map(|version| version_bounds_admit(&self.alternatives, &version))
    }
}
