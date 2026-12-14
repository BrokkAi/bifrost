//! Candidate names used by selection-wide JVM reach evidence.

use brokk_bifrost_core::analyzer::model::Language;

fn known_name(raw: &str) -> bool {
    raw.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_$~=<>!#%^&|*/+-:\\?@".contains(c))
}

/// None represents a spelling whose JVM encoding cannot be established.
pub(super) fn scala_names(raw: &str) -> Option<Vec<String>> {
    if !known_name(raw) {
        return None;
    }
    let mut names = vec![raw.to_owned()];
    let jvm = brokk_bifrost_jvm::scala::resolution::scala_jvm_member_name(raw);
    if jvm != raw {
        names.push(jvm);
    }
    Some(names)
}

pub(super) struct CandidateNames {
    names: Option<Vec<String>>,
    kotlin_properties: Vec<String>,
    structural_properties: Vec<String>,
}

// Preserve cross-language authored property spellings alongside Kotlin's
// synthetic Java-property spelling (e.g. Kotlin `val URL` -> `getURL`).
pub(super) fn structural_property_spellings(accessor: &str) -> Vec<String> {
    let mut names =
        brokk_bifrost_jvm::kotlin::resolution::kotlin_synthetic_property_spellings(accessor);
    for prefix in ["get", "is", "set"] {
        if let Some(rest) = accessor.strip_prefix(prefix)
            && let Some(first) = rest.chars().next().filter(|c| c.is_uppercase())
        {
            names.push(rest.to_owned());
            names.push(first.to_lowercase().collect::<String>() + &rest[first.len_utf8()..]);
        }
    }
    names
}

#[derive(Clone, Copy, Debug)]
pub(super) enum ReferenceRole {
    JvmCallable,
    KotlinPropertyOrCallable,
}

impl CandidateNames {
    pub(super) fn new(raw: &str, language: Language, unknown: bool, scala_var: bool) -> Self {
        let mut names = if unknown {
            None
        } else if language == Language::Scala {
            scala_names(raw)
        } else {
            Some(vec![raw.to_owned()])
        };
        if scala_var && let Some(names) = names.as_mut() {
            let setter = format!("{raw}_=");
            if let Some(alternatives) = scala_names(&setter) {
                names.extend(alternatives);
            } else {
                return Self {
                    names: None,
                    kotlin_properties: Vec::new(),
                    structural_properties: Vec::new(),
                };
            }
        }
        let kotlin_properties = names
            .iter()
            .flatten()
            .flat_map(|name| {
                brokk_bifrost_jvm::kotlin::resolution::kotlin_synthetic_property_spellings(name)
            })
            .collect();
        let structural_properties = names
            .iter()
            .flatten()
            .flat_map(|name| structural_property_spellings(name))
            .collect();
        Self {
            names,
            kotlin_properties,
            structural_properties,
        }
    }

    pub(super) fn is_known(&self) -> bool {
        self.names.is_some()
    }

    #[cfg(test)]
    pub(super) fn matches(&self, written: &str) -> bool {
        self.names
            .as_ref()
            .is_none_or(|names| names.iter().any(|name| name == written))
    }

    pub(super) fn spellings(&self) -> Option<&[String]> {
        self.names.as_deref()
    }

    pub(super) fn kotlin_properties(&self) -> Option<&[String]> {
        self.names
            .as_ref()
            .map(|_| self.kotlin_properties.as_slice())
    }

    pub(super) fn structural_properties(&self) -> Option<&[String]> {
        self.names
            .as_ref()
            .map(|_| self.structural_properties.as_slice())
    }

    pub(super) fn matches_inventory(
        &self,
        names: &std::collections::HashSet<String>,
        unknown: bool,
    ) -> bool {
        unknown
            || self
                .spellings()
                .is_none_or(|alternatives| alternatives.iter().any(|name| names.contains(name)))
    }

    #[cfg(test)]
    pub(super) fn matches_reference(
        &self,
        written: &str,
        role: ReferenceRole,
        field: bool,
        method: bool,
    ) -> bool {
        self.matches(written)
            || (method
                && matches!(role, ReferenceRole::KotlinPropertyOrCallable)
                && self.kotlin_properties.iter().any(|name| name == written))
            || (field
                && matches!(role, ReferenceRole::JvmCallable)
                && self.matches_written_accessor(written))
    }

    #[cfg(test)]
    pub(super) fn matches_structural(&self, written: &str, field: bool, method: bool) -> bool {
        self.matches(written)
            || (field && self.matches_written_accessor(written))
            || (method
                && self
                    .structural_properties
                    .iter()
                    .any(|name| name == written))
    }

    #[cfg(test)]
    fn matches_written_accessor(&self, accessor: &str) -> bool {
        let spellings = structural_property_spellings(accessor);
        spellings.iter().any(|name| self.matches(name))
    }
}

/// First ranked evidence for each name, retaining unknown-name evidence.
#[derive(Default)]
pub(super) struct NameIndex {
    first: Option<usize>,
    unknown: Option<usize>,
    names: std::collections::HashMap<String, usize>,
}

impl NameIndex {
    pub(super) fn insert(&mut self, rank: usize, names: Option<impl IntoIterator<Item = String>>) {
        self.first.get_or_insert(rank);
        if let Some(names) = names {
            for name in names {
                self.names.entry(name).or_insert(rank);
            }
        } else {
            self.unknown.get_or_insert(rank);
        }
    }

    pub(super) fn find(&self, names: Option<&[String]>) -> Option<usize> {
        let Some(names) = names else {
            return self.first;
        };
        names
            .iter()
            .filter_map(|name| self.names.get(name).copied())
            .chain(self.unknown)
            .min()
    }
}
