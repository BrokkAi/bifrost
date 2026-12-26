//! Selection-wide functional-conversion evidence for JVM dead-code coverage.

use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes;
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use tree_sitter::Node;

use super::dead_code_vetoes::{DeclFacts, FileCache, decl_facts_of};
use super::member_names::{
    CandidateNames, NameIndex, ReferenceRole, structural_property_spellings,
};

#[derive(Clone, Debug)]
pub(super) enum Trigger {
    Conversion(String),
    SourceFallback {
        location: String,
        language: &'static str,
    },
    Reference {
        location: String,
        name: Option<String>,
        jvm_name: Option<String>,
        unknown_name: bool,
        constructor: bool,
        possible_constructor: bool,
        role: ReferenceRole,
    },
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for Trigger {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;

        let (location, name, jvm_name) = match self {
            Self::Conversion(location) | Self::SourceFallback { location, .. } => {
                (location, None, None)
            }
            Self::Reference {
                location,
                name,
                jvm_name,
                ..
            } => (location, name.as_ref(), jvm_name.as_ref()),
        };
        size_of::<Self>()
            + allocation_size(location.capacity())
            + name.map_or(0, |s| allocation_size(s.capacity()))
            + jvm_name.map_or(0, |s| allocation_size(s.capacity()))
    }
}

fn kotlin_reference(location: String, name: Option<String>, possible_constructor: bool) -> Trigger {
    Trigger::Reference {
        location,
        name,
        jvm_name: None,
        unknown_name: false,
        constructor: false,
        possible_constructor,
        role: ReferenceRole::KotlinPropertyOrCallable,
    }
}

impl Trigger {
    pub(super) fn location(&self) -> &str {
        match self {
            Self::Conversion(location)
            | Self::SourceFallback { location, .. }
            | Self::Reference { location, .. } => location,
        }
    }
}

/// Visit all syntax nodes iteratively. A missing tree is uncertainty, not an
/// empty inventory. Class literals are excluded from callable references.
pub(super) fn scan(root: Node<'_>, source: &str, language: Language, file: &str) -> Vec<Trigger> {
    let mut out = Vec::new();
    // Kotlin function values and Scala eta expansion or case-clause functions
    // can convert to a SAM without explicit lambda syntax. Without contextual
    // types, either selected language may contain such a conversion (#20750).
    if let Some(language) = match language {
        Language::Kotlin => Some("Kotlin"),
        Language::Scala => Some("Scala"),
        _ => None,
    } {
        out.push(Trigger::SourceFallback {
            location: format!("{file}:1"),
            language,
        });
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let location = || format!("{file}:{}", node.start_position().row + 1);
        match (language, node.kind()) {
            (Language::Java | Language::Scala, "lambda_expression")
            | (Language::Kotlin, "lambda_literal" | "anonymous_function") => {
                out.push(Trigger::Conversion(location()))
            }
            (Language::Java, "method_reference") => {
                let parts =
                    brokk_bifrost_jvm::java::graph_support::java_method_reference_parts(node);
                let constructor = parts.is_some_and(|(_, terminal)| terminal.kind() == "new");
                let name = parts.and_then(|(_, terminal)| {
                    (terminal.kind() != "new")
                        .then(|| strip_backtick_quotes(&source[terminal.byte_range()]).to_owned())
                });
                out.push(Trigger::Reference {
                    location: location(),
                    name,
                    jvm_name: None,
                    unknown_name: false,
                    constructor,
                    possible_constructor: parts.is_none(),
                    role: ReferenceRole::JvmCallable,
                });
            }
            (Language::Kotlin, "callable_reference") => {
                if brokk_bifrost_jvm::kotlin::syntax::kotlin_class_literal_type(node).is_none() {
                    let parts =
                        brokk_bifrost_jvm::kotlin::syntax::kotlin_callable_reference_parts(node);
                    let name = parts.map(|(_, member)| {
                        strip_backtick_quotes(&source[member.byte_range()]).to_owned()
                    });
                    out.push(kotlin_reference(
                        location(),
                        name,
                        parts.is_none_or(|(receiver, _)| receiver.is_none()),
                    ));
                }
            }
            (Language::Kotlin, "navigation_expression") => {
                let suffix = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "navigation_suffix");
                if let Some(suffix) = suffix
                    && (0..suffix.child_count())
                        .any(|i| suffix.child(i).is_some_and(|c| c.kind() == "::"))
                    && brokk_bifrost_jvm::kotlin::syntax::kotlin_class_literal_type(node).is_none()
                {
                    let name = brokk_bifrost_jvm::kotlin::syntax::kotlin_navigation_member(node)
                        .map(|member| {
                            strip_backtick_quotes(&source[member.byte_range()]).to_owned()
                        });
                    out.push(kotlin_reference(location(), name, false));
                }
            }
            (Language::Scala, "method_value") => {
                let target = named_children(node)
                    .into_iter()
                    .find(|child| !child.is_extra());
                let name = target
                    .and_then(brokk_bifrost_jvm::scala::structural::expression_name_node)
                    .map(|part| strip_backtick_quotes(&source[part.byte_range()]).to_owned());
                let alternatives = name.as_deref().and_then(super::member_names::scala_names);
                let unknown_name = name.is_some() && alternatives.is_none();
                let jvm_name = alternatives.and_then(|names| names.into_iter().nth(1));
                out.push(Trigger::Reference {
                    location: location(),
                    name,
                    jvm_name,
                    unknown_name,
                    constructor: false,
                    possible_constructor: false,
                    role: ReferenceRole::JvmCallable,
                });
            }
            _ => {}
        }
        stack.extend(named_children(node));
    }
    out
}

#[derive(Clone, Copy)]
enum SamReach {
    None,
    Ordinary,
    ScalaOnly,
}

/// Indexed by the rank in the stable, location-sorted trigger list.
pub(super) struct Index<'a> {
    triggers: &'a [Trigger],
    exact: NameIndex,
    kotlin: NameIndex,
    callable_accessors: NameIndex,
    constructors: Option<usize>,
    conversion: Option<usize>,
    fallback: Option<usize>,
    scala_fallback: Option<usize>,
    reference: Option<usize>,
}

impl<'a> Index<'a> {
    pub(super) fn new(triggers: &'a [Trigger], cancelled: impl Fn() -> bool) -> Option<Self> {
        let mut index = Self {
            triggers,
            exact: NameIndex::default(),
            kotlin: NameIndex::default(),
            callable_accessors: NameIndex::default(),
            constructors: None,
            conversion: None,
            fallback: None,
            scala_fallback: None,
            reference: None,
        };
        for (rank, trigger) in triggers.iter().enumerate() {
            if cancelled() {
                return None;
            }
            match trigger {
                Trigger::Conversion(_) => {
                    index.conversion.get_or_insert(rank);
                }
                Trigger::SourceFallback { language, .. } => {
                    index.fallback.get_or_insert(rank);
                    if *language == "Scala" {
                        index.scala_fallback.get_or_insert(rank);
                    }
                }
                Trigger::Reference {
                    name,
                    jvm_name,
                    unknown_name,
                    constructor,
                    possible_constructor,
                    role,
                    ..
                } => {
                    index.reference.get_or_insert(rank);
                    if *constructor || *possible_constructor {
                        index.constructors.get_or_insert(rank);
                    }
                    if *constructor {
                        continue;
                    }
                    let names = if *unknown_name || name.is_none() {
                        None
                    } else {
                        Some(name.iter().chain(jvm_name).cloned().collect::<Vec<_>>())
                    };
                    index.exact.insert(rank, names.clone());
                    if matches!(role, ReferenceRole::KotlinPropertyOrCallable) {
                        index.kotlin.insert(rank, names);
                    } else if let Some(names) = names {
                        index.callable_accessors.insert(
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
            }
        }
        Some(index)
    }

    fn select(
        &self,
        names: &CandidateNames,
        field: bool,
        method: bool,
        java: bool,
        constructor: bool,
        sam_reach: SamReach,
    ) -> Option<(usize, bool)> {
        let ordinary_sam = matches!(sam_reach, SamReach::Ordinary);
        let sam = [
            ordinary_sam.then_some(self.conversion).flatten(),
            ordinary_sam.then_some(self.fallback).flatten(),
            ordinary_sam.then_some(self.reference).flatten(),
            matches!(sam_reach, SamReach::ScalaOnly)
                .then_some(self.scala_fallback)
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|rank| (rank, true));
        let reference = [
            constructor.then_some(self.constructors).flatten(),
            if field && java {
                self.kotlin.find(names.spellings())
            } else {
                self.exact.find(names.spellings())
            },
            (field && !java)
                .then(|| self.callable_accessors.find(names.spellings()))
                .flatten(),
            method
                .then(|| self.kotlin.find(names.kotlin_properties()))
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|rank| (rank, false));
        sam.into_iter()
            .chain(reference)
            .min_by_key(|(rank, sam)| (*rank, !sam))
    }
}

fn conversion_reach(
    abstract_candidate: bool,
    constructor: bool,
    noninterface_owner: Option<bool>,
) -> SamReach {
    if constructor || !abstract_candidate {
        SamReach::None
    } else if noninterface_owner == Some(true) {
        SamReach::ScalaOnly
    } else {
        SamReach::Ordinary
    }
}

/// An unclassified method remains a possible abstract declaration.
pub(super) fn reason(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    index: &Index<'_>,
    candidate_names: &CandidateNames,
) -> Option<String> {
    let language = brokk_bifrost_core::analyzer::common::language_for_file(candidate.source());
    let field = candidate.is_field();
    if index.triggers.is_empty() || (!candidate.is_function() && !field) {
        return None;
    }
    let abstract_candidate = candidate.is_function()
        && !facts.java_annotation_element
        && facts.possibly_abstract.unwrap_or(true);
    let owner = abstract_candidate
        .then(|| analyzer.parent_of(candidate))
        .flatten()
        .and_then(|owner| {
            (owner.is_class() && owner.source() == candidate.source())
                .then(|| decl_facts_of(analyzer, cache, language, &owner).sam_noninterface_owner)
        });
    let sam_reach = conversion_reach(abstract_candidate, facts.is_constructor, owner);
    let (rank, sam_reach) = index.select(
        candidate_names,
        field,
        candidate.is_function(),
        language == Language::Java,
        facts.is_constructor,
        sam_reach,
    )?;
    let trigger = &index.triggers[rank];
    if sam_reach {
        match trigger {
            Trigger::SourceFallback { location, language } => {
                return Some(format!(
                    "dead-code veto: selected {language} source at {location}; may contain a functional conversion; possible abstract SAM declaration (#20750)"
                ));
            }
            Trigger::Conversion(location) | Trigger::Reference { location, .. } => {
                return Some(format!(
                    "dead-code veto: functional conversion at {location}; possible abstract SAM declaration (#20750)"
                ));
            }
        }
    }
    let Trigger::Reference { location, name, .. } = trigger else {
        unreachable!("conversions only match abstract candidates")
    };
    let reach = name.as_ref().map_or_else(
        || "unknown name".to_string(),
        |name| format!("named {name:?}"),
    );
    Some(format!(
        "dead-code veto: unresolved callable reference at {location}; possible referenced callable {reach}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_parts_distinguish_constructors_and_members() {
        let mut java = tree_sitter::Parser::new();
        java.set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let source = "class getMethods {} class U { Object f = getMethods /* a */ :: /* b */ new; Object g = Class /* a */ :: /* b */ getMethods; }";
        let tree = java.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let refs = scan(tree.root_node(), source, Language::Java, "U.java");
        assert!(refs.iter().any(|t| matches!(
            t,
            Trigger::Reference {
                constructor: true,
                name: None,
                ..
            }
        )));
        assert!(refs.iter().any(|t| matches!(t, Trigger::Reference { constructor: false, name: Some(name), .. } if name == "getMethods")));

        let mut kotlin = tree_sitter::Parser::new();
        kotlin
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let source = "class Foo\nval factory = ::Foo\nval literal = Foo::class";
        let tree = kotlin.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let refs = scan(tree.root_node(), source, Language::Kotlin, "U.kt");
        assert!(refs.iter().any(|t| matches!(t, Trigger::Reference { possible_constructor: true, name: Some(name), .. } if name == "Foo")));
        assert_eq!(
            refs.iter()
                .filter(|t| matches!(t, Trigger::Reference { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn indexed_evidence_matches_first_linear_trigger() {
        let triggers = vec![
            Trigger::Reference {
                location: "a:1".into(),
                name: Some("getValue".into()),
                jvm_name: None,
                unknown_name: false,
                constructor: false,
                possible_constructor: false,
                role: ReferenceRole::JvmCallable,
            },
            Trigger::Conversion("b:1".into()),
            kotlin_reference("c:1".into(), Some("urlPath".into()), false),
            kotlin_reference("c:2".into(), Some("Factory".into()), true),
            Trigger::SourceFallback {
                location: "d:1".into(),
                language: "Scala",
            },
            Trigger::Reference {
                location: "e:1".into(),
                name: Some("+".into()),
                jvm_name: Some("$plus".into()),
                unknown_name: false,
                constructor: false,
                possible_constructor: false,
                role: ReferenceRole::JvmCallable,
            },
            Trigger::Reference {
                location: "f:1".into(),
                name: None,
                jvm_name: None,
                unknown_name: false,
                constructor: false,
                possible_constructor: false,
                role: ReferenceRole::JvmCallable,
            },
            Trigger::Reference {
                location: "g:1".into(),
                name: None,
                jvm_name: None,
                unknown_name: false,
                constructor: true,
                possible_constructor: false,
                role: ReferenceRole::JvmCallable,
            },
        ];
        for end in 0..=triggers.len() {
            let sites = &triggers[..end];
            let index = Index::new(sites, || false).unwrap();
            for language in [Language::Java, Language::Kotlin, Language::Scala] {
                for (field, method, constructor, abstract_candidate) in [
                    (false, true, false, false),
                    (false, true, false, true),
                    (false, true, true, false),
                    (true, false, false, false),
                ] {
                    for raw in ["value", "getURLPath", "$plus", "unrelated"] {
                        for unknown in [false, true] {
                            let names = CandidateNames::new(raw, language, unknown, false);
                            let expected = sites.iter().position(|trigger| match trigger {
                                Trigger::Conversion(_) | Trigger::SourceFallback { .. } => {
                                    !constructor && abstract_candidate
                                }
                                Trigger::Reference { .. } if !constructor && abstract_candidate => {
                                    true
                                }
                                Trigger::Reference {
                                    name,
                                    jvm_name,
                                    unknown_name,
                                    constructor: reference_ctor,
                                    possible_constructor,
                                    role,
                                    ..
                                } => {
                                    ((*reference_ctor || *possible_constructor) && constructor)
                                        || (!*reference_ctor
                                            && (!field
                                                || language != Language::Java
                                                || matches!(
                                                    role,
                                                    ReferenceRole::KotlinPropertyOrCallable
                                                ))
                                            && (name.is_none()
                                                || *unknown_name
                                                || name.iter().chain(jvm_name).any(|name| {
                                                    names.matches_reference(
                                                        name, *role, field, method,
                                                    )
                                                })))
                                }
                            });
                            assert_eq!(
                                index
                                    .select(
                                        &names,
                                        field,
                                        method,
                                        language == Language::Java,
                                        constructor,
                                        if !constructor && abstract_candidate {
                                            SamReach::Ordinary
                                        } else {
                                            SamReach::None
                                        },
                                    )
                                    .map(|(rank, _)| rank),
                                expected,
                                "{language:?} {raw} {field} {constructor} {abstract_candidate} {unknown} {end}"
                            );
                        }
                    }
                }
            }
        }
        assert!(Index::new(&triggers, || true).is_none());
    }

    #[test]
    fn unknown_owner_keeps_ordinary_conversion_reach() {
        assert!(matches!(
            super::conversion_reach(true, false, None),
            SamReach::Ordinary
        ));
        assert!(matches!(
            super::conversion_reach(true, false, Some(false)),
            SamReach::Ordinary
        ));
        assert!(matches!(
            super::conversion_reach(true, false, Some(true)),
            SamReach::ScalaOnly
        ));
    }

    #[test]
    fn kotlin_source_fallback_does_not_turn_class_literals_into_references() {
        let source = "package p\nclass Foo\nfun use() = Foo::class.java";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let evidence = scan(tree.root_node(), source, Language::Kotlin, "User.kt");
        assert!(matches!(
            evidence.as_slice(),
            [Trigger::SourceFallback {
                language: "Kotlin",
                ..
            }]
        ));
    }
}
