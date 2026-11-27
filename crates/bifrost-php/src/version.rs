//! Composer version ordering and constraint grammar, independent of
//! dependency acquisition and query syntax.
//!
//! Parsing and exact-version matching are pure: they read no row, workspace or
//! store. Row selection belongs to the evidence consumers.

use brokk_bifrost_core::analyzer::version_range::{VersionComparator, version_bounds_admit};

/// Package rows from `composer.json` and `composer.lock`.
pub const COMPOSER_ECOSYSTEM: &str = "composer";
/// PHP runtime and platform-package rows.
pub const PHP_TOOLCHAIN_ECOSYSTEM: &str = "php-toolchain";

/// Composer's stability levels in version order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stability {
    Dev,
    Alpha,
    Beta,
    ReleaseCandidate,
    Stable,
    Patch,
}

/// A Composer version in `VersionParser::normalize` and `version_compare`
/// order: four numeric parts (missing ones are zero, an optional `v` prefix),
/// then the stability (`dev < alpha < beta < RC < stable < patch`) and its
/// numbers, then a trailing `-dev`, which orders below the same version
/// without it. Branch names (`dev-main`) and branch aliases (`1.x-dev`) are
/// not versions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComposerVersion {
    release: [u64; 4],
    stability: Stability,
    stability_numbers: Vec<u64>,
    /// `true` sorts above `false`, so a `-dev` build (`false`) is lower.
    not_dev: bool,
}

/// A version as authored: its numeric parts, and whether a stability
/// modifier followed them.
struct Authored {
    parts: Vec<u64>,
    version: ComposerVersion,
    has_modifier: bool,
}

fn parse_authored(text: &str) -> Result<Authored, String> {
    let invalid = || format!("{text:?} is not a Composer version");
    let body = text
        .strip_prefix(['v', 'V'])
        .unwrap_or(text)
        .to_ascii_lowercase();
    let numeric = body
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(body.len());
    // In `1.0.0.beta1` the last dot separates the modifier.
    let numbers = body[..numeric].trim_end_matches('.');
    let mut rest = &body[numbers.len()..];
    let parts = numbers
        .split('.')
        .map(|part| part.parse::<u64>().map_err(|_| invalid()))
        .collect::<Result<Vec<_>, _>>()?;
    if parts.is_empty() || parts.len() > 4 {
        return Err(invalid());
    }
    let mut release = [0; 4];
    release[..parts.len()].copy_from_slice(&parts);
    rest = rest.strip_prefix(['.', '_', '-']).unwrap_or(rest);
    let mut stability = Stability::Stable;
    let mut stability_numbers = Vec::new();
    let mut has_modifier = false;
    const MODIFIERS: [(&str, Stability); 9] = [
        ("stable", Stability::Stable),
        ("alpha", Stability::Alpha),
        ("beta", Stability::Beta),
        ("patch", Stability::Patch),
        ("rc", Stability::ReleaseCandidate),
        ("pl", Stability::Patch),
        ("a", Stability::Alpha),
        ("b", Stability::Beta),
        ("p", Stability::Patch),
    ];
    if let Some((after, level)) = MODIFIERS
        .iter()
        .find_map(|(spelling, level)| rest.strip_prefix(spelling).map(|after| (after, *level)))
    {
        stability = level;
        has_modifier = true;
        rest = after;
        loop {
            let digits = rest.strip_prefix(['.', '-']).unwrap_or(rest);
            let length = digits
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(digits.len());
            if length == 0 {
                break;
            }
            stability_numbers.push(digits[..length].parse().map_err(|_| invalid())?);
            rest = &digits[length..];
        }
    }
    let dev = match rest {
        "" => false,
        "dev" | ".dev" | "-dev" => true,
        _ => return Err(invalid()),
    };
    if dev && !has_modifier {
        stability = Stability::Dev;
    }
    has_modifier |= dev;
    Ok(Authored {
        parts,
        version: ComposerVersion {
            release,
            stability,
            stability_numbers,
            not_dev: !(dev && stability != Stability::Dev),
        },
        has_modifier,
    })
}

impl ComposerVersion {
    pub fn parse(text: &str) -> Result<Self, String> {
        parse_authored(text).map(|authored| authored.version)
    }

    /// The `-dev` floor of a release, the lowest version Composer orders at
    /// or above it.
    fn dev_floor(release: [u64; 4]) -> Self {
        Self {
            release,
            stability: Stability::Dev,
            stability_numbers: Vec::new(),
            not_dev: true,
        }
    }
}

/// `parts` padded to four with part `position` (one-based) incremented by
/// `increment` and every later part zeroed: Composer's
/// `manipulateVersionString`.
fn bumped(parts: &[u64], position: usize, increment: u64) -> [u64; 4] {
    let mut release = [0; 4];
    release[..parts.len()].copy_from_slice(parts);
    release[position - 1] += increment;
    release[position..].fill(0);
    release
}

/// An authored affected-version range in Composer constraint syntax for
/// `composer` or `php-toolchain`, as Composer's `VersionParser` reads it:
/// `||` (or `|`) alternatives of comma- or space-joined constraints, each a
/// comparator (`>=`, `<`, `!=`, ...), caret (`^1.2`), tilde (`~1.2.3`),
/// wildcard (`1.2.*`) or hyphen range (`1.0 - 2.0`). A bound with no
/// stability suffix keeps Composer's `-dev` floors, so `<2.0` excludes
/// `2.0.0-beta1` and `>=1.2` admits `1.2.0-RC1`. Stability flags (`@beta`)
/// only affect resolution and are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerVersionRange {
    ecosystem: &'static str,
    alternatives: Vec<Vec<(VersionComparator, ComposerVersion)>>,
}

impl ComposerVersionRange {
    pub fn parse(ecosystem: &str, text: &str) -> Result<Self, String> {
        let ecosystem = match ecosystem {
            COMPOSER_ECOSYSTEM => COMPOSER_ECOSYSTEM,
            PHP_TOOLCHAIN_ECOSYSTEM => PHP_TOOLCHAIN_ECOSYSTEM,
            _ => unreachable!("{ecosystem} is not a Composer version ecosystem"),
        };
        let alternatives = text
            .split("||")
            .flat_map(|part| part.split('|'))
            .map(parse_conjunction)
            .collect::<Result<_, String>>()?;
        Ok(Self {
            ecosystem,
            alternatives,
        })
    }
}

const COMPARATORS: [(&str, VersionComparator); 8] = [
    (">=", VersionComparator::GreaterOrEqual),
    ("<=", VersionComparator::LessOrEqual),
    ("<>", VersionComparator::NotEqual),
    ("!=", VersionComparator::NotEqual),
    ("==", VersionComparator::Equal),
    (">", VersionComparator::Greater),
    ("<", VersionComparator::Less),
    ("=", VersionComparator::Equal),
];

/// One `||` alternative: constraints joined by commas or spaces. An operator
/// may stand apart from its version (`>= 1.0`), and ` - ` joins a hyphen
/// range.
fn parse_conjunction(text: &str) -> Result<Vec<(VersionComparator, ComposerVersion)>, String> {
    let tokens = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>();
    if tokens.is_empty() {
        return Err(format!("{text:?} has an empty Composer constraint"));
    }
    let mut bounds = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let mut token = tokens[index].to_owned();
        let bare_operator = COMPARATORS.iter().any(|(spelling, _)| token == *spelling)
            || token == "^"
            || token == "~";
        if bare_operator {
            index += 1;
            let version = tokens
                .get(index)
                .ok_or_else(|| format!("{text:?} has an operator with no version"))?;
            token.push_str(version);
        }
        if tokens.get(index + 1) == Some(&"-") {
            let upper = tokens
                .get(index + 2)
                .ok_or_else(|| format!("{text:?} has a hyphen range with no upper bound"))?;
            hyphen_bounds(&token, upper, &mut bounds)?;
            index += 3;
            continue;
        }
        constraint_bounds(&token, &mut bounds)?;
        index += 1;
    }
    Ok(bounds)
}

fn strip_stability_flag(text: &str) -> &str {
    match text.rsplit_once('@') {
        Some((constraint, flag))
            if ["stable", "rc", "beta", "alpha", "dev"]
                .contains(&flag.to_ascii_lowercase().as_str()) =>
        {
            constraint
        }
        _ => text,
    }
}

/// The lower bound of a caret, tilde or hyphen range: the version itself,
/// lowered to its `-dev` floor when it names no stability.
fn lower_bound(authored: &Authored) -> ComposerVersion {
    if authored.has_modifier {
        authored.version.clone()
    } else {
        ComposerVersion::dev_floor(authored.version.release)
    }
}

fn constraint_bounds(
    text: &str,
    bounds: &mut Vec<(VersionComparator, ComposerVersion)>,
) -> Result<(), String> {
    use VersionComparator::{GreaterOrEqual, Less};
    let text = strip_stability_flag(text);
    if matches!(text, "*" | "x" | "X") {
        return Ok(());
    }
    if let Some(version) = text.strip_prefix('^') {
        let authored = parse_authored(version)?;
        let parts = &authored.parts;
        let position = if parts[0] != 0 || parts.len() == 1 {
            1
        } else if parts[1] != 0 || parts.len() == 2 {
            2
        } else {
            3
        };
        bounds.push((GreaterOrEqual, lower_bound(&authored)));
        bounds.push((Less, ComposerVersion::dev_floor(bumped(parts, position, 1))));
        return Ok(());
    }
    if let Some(version) = text.strip_prefix('~') {
        if version.starts_with('>') {
            return Err(format!(
                "{text:?} uses Ruby's ~>; Composer spells it ~ or >="
            ));
        }
        let authored = parse_authored(version)?;
        let position = authored.parts.len().saturating_sub(1).max(1);
        bounds.push((GreaterOrEqual, lower_bound(&authored)));
        bounds.push((
            Less,
            ComposerVersion::dev_floor(bumped(&authored.parts, position, 1)),
        ));
        return Ok(());
    }
    if let Some(prefix) = ["*", "x", "X"]
        .iter()
        .find_map(|wildcard| text.strip_suffix(wildcard)?.strip_suffix('.'))
    {
        let authored = parse_authored(prefix)?;
        if authored.has_modifier || authored.parts.len() > 3 {
            return Err(format!("{text:?} is not a Composer wildcard"));
        }
        let position = authored.parts.len();
        let low = bumped(&authored.parts, position, 0);
        if low != [0; 4] {
            bounds.push((GreaterOrEqual, ComposerVersion::dev_floor(low)));
        }
        bounds.push((
            Less,
            ComposerVersion::dev_floor(bumped(&authored.parts, position, 1)),
        ));
        return Ok(());
    }
    let (comparator, version) = COMPARATORS
        .iter()
        .find_map(|(spelling, comparator)| {
            text.strip_prefix(spelling).map(|rest| (*comparator, rest))
        })
        .unwrap_or((VersionComparator::Equal, text));
    let authored = parse_authored(version)?;
    let bound = if matches!(comparator, Less | GreaterOrEqual) {
        lower_bound(&authored)
    } else {
        authored.version
    };
    bounds.push((comparator, bound));
    Ok(())
}

fn hyphen_bounds(
    lower: &str,
    upper: &str,
    bounds: &mut Vec<(VersionComparator, ComposerVersion)>,
) -> Result<(), String> {
    let low = parse_authored(lower)?;
    let high = parse_authored(upper)?;
    bounds.push((VersionComparator::GreaterOrEqual, lower_bound(&low)));
    // A complete upper bound is inclusive; a partial one covers every
    // release it names.
    if high.parts.len() >= 3 || high.has_modifier {
        bounds.push((VersionComparator::LessOrEqual, high.version));
    } else {
        bounds.push((
            VersionComparator::Less,
            ComposerVersion::dev_floor(bumped(&high.parts, high.parts.len(), 1)),
        ));
    }
    Ok(())
}

impl ComposerVersionRange {
    /// The Composer ecosystem this range was parsed for.
    pub fn ecosystem(&self) -> &'static str {
        self.ecosystem
    }

    /// Whether a row of this range's ecosystem with this `source` names a
    /// comparable selected version. A path-repository package's code need not
    /// be any release.
    pub fn row_selects_version(&self, source: Option<&str>) -> bool {
        !source.is_some_and(|source| source.starts_with("path:"))
    }

    /// Whether the recorded exact version text is in this range. `None` when
    /// the text is not a comparable release: a branch version (`dev-main`,
    /// `1.x-dev`) has no ordering against a range.
    pub fn matches_exact(&self, version: &str) -> Option<bool> {
        let version = ComposerVersion::parse(version).ok()?;
        if version.stability == Stability::Dev {
            return None;
        }
        Some(version_bounds_admit(&self.alternatives, &version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> ComposerVersion {
        ComposerVersion::parse(text).unwrap()
    }

    fn admits(range: &str, candidate: &str) -> bool {
        version_bounds_admit(
            &ComposerVersionRange::parse(COMPOSER_ECOSYSTEM, range)
                .unwrap()
                .alternatives,
            &version(candidate),
        )
    }

    /// Composer ordering and constraint forms, checked against the answers
    /// `Composer\Semver\Semver::satisfies` gives.
    #[test]
    fn composer_versions_and_constraints_follow_composer_semantics() {
        for (lower, higher) in [
            ("1.0.0-dev", "1.0.0-alpha1"),
            ("1.0.0-alpha1", "1.0.0-beta1"),
            ("1.0.0-beta1", "1.0.0-beta2"),
            ("1.0.0-beta2-dev", "1.0.0-beta2"),
            ("1.0.0-beta2", "1.0.0-RC1"),
            ("1.0.0-RC1", "1.0.0"),
            ("1.0.0", "1.0.0-p1"),
            ("1.9", "1.10"),
        ] {
            assert!(version(lower) < version(higher), "{lower} < {higher}");
        }
        assert_eq!(version("v1.2"), version("1.2.0.0"));
        assert_eq!(version("1.0.0-b2"), version("1.0.0beta2"));
        assert_eq!(version("1.0.0.RC.1"), version("1.0.0-rc1"));
        for invalid in ["", "dev-main", "1.x-dev", "1.2.3.4.5", "1..0", "junk"] {
            assert!(ComposerVersion::parse(invalid).is_err(), "{invalid:?}");
        }
        assert!(admits("^1.2", "1.9.9"));
        assert!(!admits("^1.2", "2.0.0-beta1"));
        assert!(admits("^1.2", "1.2.0-RC1"));
        assert!(admits("^0.3", "0.3.9"));
        assert!(!admits("^0.3", "0.4.0"));
        assert!(!admits("^0.0.3", "0.0.4"));
        assert!(admits("~1.2", "1.9"));
        assert!(!admits("~1.2", "2.0"));
        assert!(!admits("~1.2.3", "1.3.0"));
        assert!(admits("1.2.*", "1.2.99"));
        assert!(!admits("1.2.*", "1.3.0-alpha1"));
        assert!(admits("1.0 - 2.0", "2.0.5"));
        assert!(!admits("1.0 - 2.0", "2.1.0"));
        assert!(!admits("1.0.0 - 2.1.0", "2.1.1"));
        assert!(!admits("<2.0", "2.0.0-beta1"));
        assert!(admits("<=2.0", "2.0.0-beta1"));
        assert!(admits(">= 1.0, <1.2 || ^2.1", "2.5"));
        assert!(admits(">=1.0 <1.2 | 3.0", "3.0.0"));
        assert!(admits("!=1.0.1", "1.0.2"));
        assert!(admits("^3.8@RC", "3.8.0-RC1"));
        assert!(admits("*", "0.0.1"));
        for invalid in ["", "<", "~>1.0", ">= x", "1.0 -"] {
            assert!(
                ComposerVersionRange::parse(COMPOSER_ECOSYSTEM, invalid).is_err(),
                "{invalid:?}"
            );
        }
    }
}
