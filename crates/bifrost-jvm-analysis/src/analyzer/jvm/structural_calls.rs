//! Conservative Scala structural-refinement member reach.

use brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes;
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use tree_sitter::Node;

use super::dead_code_vetoes::node_text;
use super::member_names::{CandidateNames, NameIndex, structural_property_spellings};

pub(super) struct Index<'a> {
    sites: &'a [(Option<Vec<String>>, String)],
    exact: NameIndex,
    accessors: NameIndex,
}

impl<'a> Index<'a> {
    pub(super) fn new(
        sites: &'a [(Option<Vec<String>>, String)],
        cancelled: impl Fn() -> bool,
    ) -> Option<Self> {
        let mut index = Self {
            sites,
            exact: NameIndex::default(),
            accessors: NameIndex::default(),
        };
        for (rank, (names, _)) in sites.iter().enumerate() {
            if cancelled() {
                return None;
            }
            index.exact.insert(rank, names.clone());
            if let Some(names) = names {
                index.accessors.insert(
                    rank,
                    Some(
                        names
                            .iter()
                            .flat_map(|name| structural_property_spellings(name))
                            .collect::<Vec<_>>(),
                    ),
                );
            }
        }
        Some(index)
    }

    /// Earliest named site applicable to a member or a type.
    pub(super) fn first_match(
        &self,
        names: &CandidateNames,
        field: bool,
        method: bool,
    ) -> Option<usize> {
        [
            self.exact.find(names.spellings()),
            field
                .then(|| self.accessors.find(names.spellings()))
                .flatten(),
            method
                .then(|| self.exact.find(names.structural_properties()))
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(super) fn reason(
        &self,
        names: &CandidateNames,
        field: bool,
        method: bool,
    ) -> Option<String> {
        if !field && !method {
            return None;
        }
        let rank = self.first_match(names, field, method)?;
        let (site_names, location) = &self.sites[rank];
        Some(if site_names.is_some() && names.is_known() {
            format!(
                "dead-code veto: Scala structural refinement at {location}; same-named JVM members may be reached (#20749)"
            )
        } else {
            format!(
                "dead-code veto: Scala structural refinement at {location}; unknown JVM member name may reach any member (#20749)"
            )
        })
    }
}

/// Every name in a structural refinement may be looked up reflectively from
/// any selected file. Missing member names widen to all methods and values.
pub(super) fn members(
    root: Node<'_>,
    source: &str,
    file: &str,
) -> Vec<(Option<Vec<String>>, String)> {
    let mut result = Vec::new();
    let mut pending = vec![(root, false)];
    while let Some((node, in_refinement)) = pending.pop() {
        let in_refinement =
            in_refinement || matches!(node.kind(), "structural_type" | "refinement");
        if in_refinement
            && matches!(
                node.kind(),
                "function_declaration"
                    | "function_definition"
                    | "val_declaration"
                    | "var_declaration"
                    | "val_definition"
                    | "var_definition"
            )
        {
            let names =
                brokk_bifrost_jvm::scala::structural::scala_declaration_binding_names(node, source);
            if names.is_empty() {
                result.push((None, format!("{file}:{}", node.start_position().row + 1)));
            }
            for name in names {
                let raw = strip_backtick_quotes(node_text(name, source));
                let mut alternatives = super::member_names::scala_names(raw);
                // A structural var can be read through its getter and written
                // through the Scala setter, whose JVM spelling encodes `=`.
                if matches!(node.kind(), "var_declaration" | "var_definition")
                    && let Some(names) = alternatives.as_mut()
                {
                    if let Some(setters) = super::member_names::scala_names(&format!("{raw}_=")) {
                        names.extend(setters);
                    } else {
                        alternatives = None;
                    }
                }
                result.push((
                    alternatives,
                    format!("{file}:{}", node.start_position().row + 1),
                ));
            }
        }
        pending.extend(
            named_children(node)
                .into_iter()
                .map(|child| (child, in_refinement)),
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::Language;

    #[test]
    fn indexed_structural_reach_matches_first_linear_site() {
        let sites = vec![
            (Some(vec!["getURLPath".into()]), "a:1".into()),
            (Some(vec!["+".into(), "$plus".into()]), "b:1".into()),
            (None, "c:1".into()),
        ];
        for end in 0..=sites.len() {
            let selected = &sites[..end];
            let index = Index::new(selected, || false).unwrap();
            for language in [Language::Java, Language::Kotlin, Language::Scala] {
                for name in ["urlPath", "URLPath", "$plus", "other"] {
                    for unknown in [false, true] {
                        let candidate = CandidateNames::new(name, language, unknown, false);
                        for (field, method) in [(true, false), (false, true)] {
                            let expected = selected.iter().find(|(names, _)| {
                                names.as_ref().is_none_or(|names| {
                                    names.iter().any(|name| {
                                        candidate.matches_structural(name, field, method)
                                    })
                                })
                            });
                            let reason = index.reason(&candidate, field, method);
                            assert_eq!(reason.is_some(), expected.is_some());
                            if let Some((_, location)) = expected {
                                assert!(reason.unwrap().contains(location));
                            }
                        }
                    }
                }
            }
        }
        assert!(Index::new(&sites, || true).is_none());
    }
}
