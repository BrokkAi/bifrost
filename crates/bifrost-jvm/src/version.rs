//! Maven `ComparableVersion` ordering and version-range grammar, independent
//! of dependency acquisition and query syntax.
//!
//! Parsing and exact-version matching are pure: they read no row, workspace or
//! store. Row selection belongs to the evidence consumers.

use std::cmp::Ordering;

use brokk_bifrost_core::analyzer::version_range::{
    VersionComparator, parse_version_comparators, parse_version_interval, version_bounds_admit,
};

/// Package rows from Maven build files.
pub const MAVEN_ECOSYSTEM: &str = "maven";
/// JDK rows: compile targets and runtime pins.
pub const JVM_TOOLCHAIN_ECOSYSTEM: &str = "jvm-toolchain";

/// One version in Maven's `ComparableVersion` order: items split at `.`,
/// `-` and digit/letter transitions, `-` and transitions opening a sublist;
/// trailing zeros and release qualifiers normalized away; qualifiers ordered
/// `alpha < beta < milestone < rc = cr < snapshot < "" = ga = final = release
/// < sp`, then any other qualifier lexically.
#[derive(Debug, Clone)]
pub struct MavenVersion {
    items: Vec<VersionItem>,
}

#[derive(Debug, Clone)]
enum VersionItem {
    /// Decimal digits without leading zeros; empty is zero.
    Int(String),
    /// A lowercase qualifier after aliasing.
    Text(String),
    List(Vec<VersionItem>),
}

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
/// Index of the release qualifier in [`QUALIFIERS`].
const RELEASE: usize = 5;
/// Bounds the sublist depth that ordering recurses through.
const MAX_VERSION_BYTES: usize = 256;

impl MavenVersion {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty()
            || text.len() > MAX_VERSION_BYTES
            || text.contains(|c: char| {
                c.is_whitespace() || matches!(c, ',' | '[' | ']' | '(' | ')' | '$' | '{' | '}')
            })
        {
            return Err(format!("{text:?} is not a Maven version"));
        }
        let version = text.to_ascii_lowercase();
        let bytes = version.as_bytes();
        // Each open list is the last element of the one below it, so the stack
        // holds the whole tree until the end folds it back together.
        let mut stack = vec![Vec::new()];
        let mut digit = false;
        let mut start = 0;
        for (index, &byte) in bytes.iter().enumerate() {
            let list = stack.last_mut().expect("root list");
            match byte {
                b'.' | b'-' => {
                    list.push(if index == start {
                        VersionItem::Int(String::new())
                    } else {
                        version_item(digit, &version[start..index], false)
                    });
                    start = index + 1;
                    if byte == b'-' {
                        stack.push(Vec::new());
                    }
                }
                b'0'..=b'9' => {
                    if !digit && index > start {
                        // `1.0.0.X1 < 1.0.0-X2`: a qualifier before a number
                        // opens a sublist as `-` would.
                        if !list.is_empty() {
                            stack.push(Vec::new());
                        }
                        let list = stack.last_mut().expect("root list");
                        list.push(version_item(false, &version[start..index], true));
                        start = index;
                        stack.push(Vec::new());
                    }
                    digit = true;
                }
                _ => {
                    if digit && index > start {
                        list.push(version_item(true, &version[start..index], false));
                        start = index;
                        stack.push(Vec::new());
                    }
                    digit = false;
                }
            }
        }
        if bytes.len() > start {
            if !digit && !stack.last().expect("root list").is_empty() {
                stack.push(Vec::new());
            }
            stack.last_mut().expect("root list").push(version_item(
                digit,
                &version[start..],
                false,
            ));
        }
        while stack.len() > 1 {
            let mut child = stack.pop().expect("more than one list");
            normalize(&mut child);
            stack
                .last_mut()
                .expect("root list")
                .push(VersionItem::List(child));
        }
        let mut items = stack.pop().expect("root list");
        normalize(&mut items);
        Ok(Self { items })
    }

    /// The semver activation coordinate for this version (#11371), or `None`
    /// when it does not start with a number. The leading numeric items are
    /// major, minor and patch, missing ones zero, so `2.6` is `2.6.0`. What
    /// follows decides how the rest is kept. A qualifier Maven orders before
    /// the release (`alpha`, `beta`, `milestone`, `rc`, `snapshot`) becomes
    /// semver prerelease identifiers, so `2.7-rc1` is `2.7.0-rc.1`; semver
    /// requirements match a prerelease only against a comparator that names
    /// one on the same release, so such a version activates nothing broader.
    /// Anything Maven orders after
    /// the release (a fourth number, `sp`, or another qualifier such as Guava's
    /// `jre`) is below semver's resolution and becomes build metadata, which
    /// requirements ignore: a pack requirement reads `32.1.2-jre` as `32.1.2`.
    pub fn coordinate_version(&self) -> Option<semver::Version> {
        let release = self
            .items
            .iter()
            .take(3)
            .take_while(|item| matches!(item, VersionItem::Int(_)))
            .count();
        if release == 0 {
            return None;
        }
        let component = |index: usize| match self.items.get(index) {
            Some(VersionItem::Int(digits)) if index < release && !digits.is_empty() => {
                digits.parse::<u64>().ok()
            }
            _ => Some(0),
        };
        let mut version = semver::Version::new(component(0)?, component(1)?, component(2)?);
        let rest = &self.items[release..];
        if rest.is_empty() {
            return Some(version);
        }
        // Flatten the remaining items in order with an explicit stack; empty
        // items are release markers and zeros that semver cannot spell.
        let mut identifiers = Vec::new();
        let mut pending: Vec<&VersionItem> = rest.iter().rev().collect();
        while let Some(item) = pending.pop() {
            match item {
                VersionItem::Int(digits) if digits.is_empty() => identifiers.push("0".to_owned()),
                VersionItem::Int(digits) => identifiers.push(digits.clone()),
                VersionItem::Text(text) if text.is_empty() => {}
                VersionItem::Text(text) => identifiers.push(
                    text.chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                        .collect(),
                ),
                VersionItem::List(items) => pending.extend(items.iter().rev()),
            }
        }
        if identifiers.is_empty() {
            return Some(version);
        }
        let joined = identifiers.join(".");
        let prerelease = identifiers
            .first()
            .is_some_and(|first| QUALIFIERS[..RELEASE].contains(&first.as_str()));
        if prerelease {
            version.pre = semver::Prerelease::new(&joined)
                .expect("sanitized Maven qualifiers are semver identifiers");
        } else {
            version.build = semver::BuildMetadata::new(&joined)
                .expect("sanitized Maven qualifiers are semver identifiers");
        }
        Some(version)
    }
}

fn version_item(digit: bool, text: &str, followed_by_digit: bool) -> VersionItem {
    if digit {
        return VersionItem::Int(text.trim_start_matches('0').to_owned());
    }
    let text = match text {
        "a" if followed_by_digit => "alpha",
        "b" if followed_by_digit => "beta",
        "m" if followed_by_digit => "milestone",
        "ga" | "final" | "release" => "",
        "cr" => "rc",
        text => text,
    };
    VersionItem::Text(text.to_owned())
}

impl VersionItem {
    fn is_null(&self) -> bool {
        match self {
            Self::Int(digits) => digits.is_empty(),
            Self::Text(text) => text.is_empty(),
            Self::List(items) => items.is_empty(),
        }
    }
}

/// Drop trailing null items, looking through trailing sublists.
fn normalize(items: &mut Vec<VersionItem>) {
    let mut index = items.len();
    while index > 0 {
        index -= 1;
        if items[index].is_null() {
            items.remove(index);
        } else if !matches!(items[index], VersionItem::List(_)) {
            break;
        }
    }
}

fn qualifier_rank(text: &str) -> String {
    match QUALIFIERS.iter().position(|qualifier| *qualifier == text) {
        Some(index) => index.to_string(),
        None => format!("{}-{text}", QUALIFIERS.len()),
    }
}

/// `ComparableVersion`'s item order; `None` is a missing item.
fn compare_items(left: &VersionItem, right: Option<&VersionItem>) -> Ordering {
    use VersionItem::{Int, List, Text};
    match (left, right) {
        (Int(digits), None) => {
            if digits.is_empty() {
                Ordering::Equal
            } else {
                Ordering::Greater
            }
        }
        (Int(left), Some(Int(right))) => left.len().cmp(&right.len()).then(left.cmp(right)),
        (Int(_), Some(_)) => Ordering::Greater,
        (Text(text), None) => qualifier_rank(text).cmp(&RELEASE.to_string()),
        (Text(_), Some(Int(_))) => Ordering::Less,
        (Text(left), Some(Text(right))) => qualifier_rank(left).cmp(&qualifier_rank(right)),
        (Text(_), Some(List(_))) => Ordering::Less,
        (List(items), None) => items
            .iter()
            .map(|item| compare_items(item, None))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal),
        (List(_), Some(Int(_))) => Ordering::Less,
        (List(_), Some(Text(_))) => Ordering::Greater,
        (List(left), Some(List(right))) => compare_lists(left, right),
    }
}

fn compare_lists(left: &[VersionItem], right: &[VersionItem]) -> Ordering {
    for index in 0..left.len().max(right.len()) {
        let ordering = match (left.get(index), right.get(index)) {
            (Some(left), right) => compare_items(left, right),
            (None, Some(right)) => compare_items(right, None).reverse(),
            (None, None) => unreachable!("index below the longer length"),
        };
        if ordering.is_ne() {
            return ordering;
        }
    }
    Ordering::Equal
}

impl Ord for MavenVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_lists(&self.items, &other.items)
    }
}

impl PartialOrd for MavenVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for MavenVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for MavenVersion {}

/// An authored affected-version range over Maven versions. Alternatives are
/// joined by `||`; each is Maven range syntax, a comma-joined union of
/// intervals (`[1.0,2.0)`, `(,1.0],[1.2,)`, `[1.2.3]`), or whitespace-joined
/// comparators (`>=1.0 <1.11.0`). A bare version is Maven's soft
/// requirement, not a set of versions, so it is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenVersionRange {
    alternatives: Vec<Vec<(VersionComparator, MavenVersion)>>,
}

impl MavenVersionRange {
    pub fn parse(ecosystem: &str, text: &str) -> Result<Self, String> {
        assert!(
            ecosystem == MAVEN_ECOSYSTEM || ecosystem == JVM_TOOLCHAIN_ECOSYSTEM,
            "Maven version range for {ecosystem}"
        );
        let mut alternatives = Vec::new();
        for alternative in text.split("||").map(str::trim) {
            if alternative.starts_with(['[', '(']) {
                let mut rest = alternative;
                while !rest.is_empty() {
                    let end = rest
                        .find([']', ')'])
                        .ok_or_else(|| format!("{alternative:?} has an unclosed interval"))?;
                    alternatives.push(parse_version_interval(&rest[..=end], MavenVersion::parse)?);
                    rest = rest[end + 1..].trim_start();
                    if let Some(next) = rest.strip_prefix(',') {
                        rest = next.trim_start();
                        if rest.is_empty() {
                            return Err(format!("{alternative:?} ends with a comma"));
                        }
                    } else if !rest.is_empty() {
                        return Err(format!("{alternative:?} joins intervals without a comma"));
                    }
                }
            } else if alternative.starts_with(|c: char| c.is_ascii_alphanumeric()) {
                return Err(format!(
                    "{alternative:?} is a Maven soft requirement, not a range; write [{alternative}] for one version"
                ));
            } else {
                let bounds = parse_version_comparators(alternative, MavenVersion::parse)?;
                if bounds.is_empty() {
                    return Err("an empty Maven version range alternative".into());
                }
                alternatives.push(bounds);
            }
        }
        Ok(Self { alternatives })
    }

    pub fn matches(&self, version: &MavenVersion) -> bool {
        version_bounds_admit(&self.alternatives, version)
    }
}

impl MavenVersionRange {
    /// Whether `ecosystem` is one of the Maven version ecosystems.
    pub fn is_maven_ecosystem(ecosystem: &str) -> bool {
        ecosystem == MAVEN_ECOSYSTEM || ecosystem == JVM_TOOLCHAIN_ECOSYSTEM
    }

    /// Whether the recorded exact version text is in this range.
    pub fn matches_exact(&self, version: &str) -> Result<bool, String> {
        MavenVersion::parse(version).map(|version| self.matches(&version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Maven's own `ComparableVersionTest` orderings, an oracle independent
    /// of this port.
    #[test]
    fn maven_version_order_matches_comparable_version() {
        let qualifiers = [
            "1-alpha2snapshot",
            "1-alpha2",
            "1-alpha-123",
            "1-beta-2",
            "1-beta123",
            "1-m2",
            "1-m11",
            "1-rc",
            "1-cr2",
            "1-rc123",
            "1-SNAPSHOT",
            "1",
            "1-sp",
            "1-sp2",
            "1-sp123",
            "1-abc",
            "1-def",
            "1-pom-1",
            "1-1-snapshot",
            "1-1",
            "1-2",
            "1-123",
        ];
        let numbers = [
            "2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1",
            "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11",
            "11", "11.a", "11b", "11c", "11m",
        ];
        for ordered in [&qualifiers[..], &numbers[..]] {
            for (index, left) in ordered.iter().enumerate() {
                for right in &ordered[index + 1..] {
                    let (low, high) = (
                        MavenVersion::parse(left).unwrap(),
                        MavenVersion::parse(right).unwrap(),
                    );
                    assert!(low < high, "{left} < {right}");
                }
            }
        }
        for (left, right) in [
            ("1", "1.0.0"),
            ("1-ga", "1"),
            ("1.0-final", "1.0"),
            ("1-cr1", "1-rc1"),
            ("1a1", "1-alpha-1"),
            ("1.0.RELEASE", "1.0"),
        ] {
            assert_eq!(
                MavenVersion::parse(left).unwrap(),
                MavenVersion::parse(right).unwrap(),
                "{left} = {right}"
            );
        }
    }

    #[test]
    fn maven_ranges_accept_interval_unions_and_comparators() {
        let cases = [
            ("[1.0,2.0)", "1.5", true),
            ("[1.0,2.0)", "2.0", false),
            ("[1.0,2.0)", "2.0-rc1", true),
            ("(,1.0],[1.2,)", "1.1", false),
            ("(,1.0],[1.2,)", "1.2.1", true),
            ("[1.2.3]", "1.2.3.0", true),
            ("<10.2.10", "10.2.9", true),
            ("<10.2.10", "10.2.10", false),
            (">=2.0 <2.17.1 || [2.3.0]", "2.3", true),
        ];
        for (range, version, expected) in cases {
            let parsed = MavenVersionRange::parse(MAVEN_ECOSYSTEM, range).unwrap();
            assert_eq!(
                parsed.matches(&MavenVersion::parse(version).unwrap()),
                expected,
                "{version} in {range}"
            );
        }
        for invalid in [
            "1.0",
            "[1.0,2.0",
            "[1.0][2.0]",
            "[1.0],",
            "(1.0)",
            "[2.0,1.0]",
            "",
        ] {
            assert!(
                MavenVersionRange::parse(MAVEN_ECOSYSTEM, invalid).is_err(),
                "{invalid}"
            );
        }
    }
}
