//! Version-bound vocabulary shared by ecosystem version-range parsers.
//!
//! The ecosystem supplies its own version grammar and ordering; these helpers
//! only parse and evaluate comparator and interval notation over them.

use std::cmp::Ordering;

/// One authored bound of an affected-version range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionComparator {
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    Equal,
    /// Composer's `!=`; `parse_version_comparators` does not produce it.
    NotEqual,
}

impl VersionComparator {
    /// Whether a version ordered `ordering` against the bound satisfies it.
    pub fn admits(self, ordering: Ordering) -> bool {
        match self {
            Self::Less => ordering == Ordering::Less,
            Self::LessOrEqual => ordering != Ordering::Greater,
            Self::Greater => ordering == Ordering::Greater,
            Self::GreaterOrEqual => ordering != Ordering::Less,
            Self::Equal => ordering == Ordering::Equal,
            Self::NotEqual => ordering != Ordering::Equal,
        }
    }
}

/// Parse whitespace-joined comparators (`>=1.0 <1.11.0`, `>= 1.0`). The
/// ecosystem supplies `parse_version`, so its own version grammar decides
/// which bounds are valid.
pub fn parse_version_comparators<V>(
    text: &str,
    parse_version: impl Fn(&str) -> Result<V, String>,
) -> Result<Vec<(VersionComparator, V)>, String> {
    let tokens = text.split_whitespace().collect::<Vec<_>>();
    let mut bounds = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        let (comparator, rest) = [
            (">=", VersionComparator::GreaterOrEqual),
            ("<=", VersionComparator::LessOrEqual),
            (">", VersionComparator::Greater),
            ("<", VersionComparator::Less),
            ("=", VersionComparator::Equal),
        ]
        .into_iter()
        .find_map(|(prefix, comparator)| token.strip_prefix(prefix).map(|rest| (comparator, rest)))
        .ok_or_else(|| format!("{token:?} needs a comparator (<, <=, >, >=, =)"))?;
        let version = if rest.is_empty() {
            index += 1;
            *tokens
                .get(index)
                .ok_or_else(|| format!("{token:?} has no version"))?
        } else {
            rest
        };
        bounds.push((comparator, parse_version(version)?));
        index += 1;
    }
    Ok(bounds)
}

/// Parse one interval in the bracket notation NuGet and Maven share:
/// `[1.0,2.0)`, `(,1.0]`, `[1.0,)` and the exact `[1.2.3]`. `(1.0)` is empty
/// and a lower bound above the upper one is an error. `parse_version` supplies
/// the ecosystem's own version grammar.
pub fn parse_version_interval<V: Ord>(
    text: &str,
    parse_version: impl Fn(&str) -> Result<V, String>,
) -> Result<Vec<(VersionComparator, V)>, String> {
    let invalid = || format!("{text:?} is not interval notation");
    let inclusive_lower = text.starts_with('[');
    let inclusive_upper = text.ends_with(']');
    if !text.starts_with(['[', '(']) || !text.ends_with([']', ')']) || text.len() < 2 {
        return Err(invalid());
    }
    let inner = &text[1..text.len() - 1];
    let Some((lower, upper)) = inner.split_once(',') else {
        if !(inclusive_lower && inclusive_upper) {
            return Err(invalid());
        }
        return Ok(vec![(
            VersionComparator::Equal,
            parse_version(inner.trim())?,
        )]);
    };
    let (lower, upper) = (lower.trim(), upper.trim());
    if (lower.is_empty() && upper.is_empty()) || upper.contains(',') {
        return Err(invalid());
    }
    let mut bounds = Vec::new();
    if !lower.is_empty() {
        let comparator = if inclusive_lower {
            VersionComparator::GreaterOrEqual
        } else {
            VersionComparator::Greater
        };
        bounds.push((comparator, parse_version(lower)?));
    }
    if !upper.is_empty() {
        let comparator = if inclusive_upper {
            VersionComparator::LessOrEqual
        } else {
            VersionComparator::Less
        };
        bounds.push((comparator, parse_version(upper)?));
    }
    if let [(_, lower), (_, upper)] = bounds.as_slice()
        && lower > upper
    {
        return Err(format!("{text:?} has a lower bound above its upper bound"));
    }
    Ok(bounds)
}

/// Whether `version` satisfies every bound of at least one `||` alternative.
pub fn version_bounds_admit<V: Ord>(
    alternatives: &[Vec<(VersionComparator, V)>],
    version: &V,
) -> bool {
    alternatives.iter().any(|bounds| {
        bounds
            .iter()
            .all(|(comparator, bound)| comparator.admits(version.cmp(bound)))
    })
}
