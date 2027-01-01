//! Java's usage-graph scans: the per-symbol forward scan
//! ([`extractor`]/[`hits`]) and the whole-workspace inverted per-file walk
//! ([`inverted`]), both resolving references through [`resolver`] and
//! [`return_type`] -- the shared Java resolution library the definition route
//! also reads.
//!
//! No analyzer handle appears here. `brokk-bifrost-analysis` downcasts once and
//! hands over a [`JavaGraphSource`] plus the
//! [`JavaSource`](crate::java::graph_support::JavaSource) the memoized Java
//! products come from.

pub mod extractor;
pub mod hits;
pub mod inverted;
pub mod resolver;
pub mod return_type;
mod value_scope;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, RelationalDefinitionFrontier};

/// The *dispatching* analyzer's side of a Java usage-graph scan.
///
/// Deliberately not the Java analyzer, for the reason recorded on
/// `PythonGraphSource`: in a mixed workspace the query is issued against a
/// `MultiAnalyzer`, whose relational frontier spans every language delegate and
/// whose `get_ancestors` crosses language boundaries. Java depends on that
/// reach twice over -- the JVM realm is one candidate space (#1237), so a Java
/// file naming a Kotlin or Scala class next door resolves only through the
/// workspace frontier -- so this stays separate from the
/// [`JavaSource`](crate::java::graph_support::JavaSource) that answers the
/// Java-only questions.
#[derive(Clone, Copy)]
pub struct JavaGraphSource<'a> {
    /// Proof that a request scope is open: the import accessors reached from
    /// this source cross the import tier's storage (issue #2423).
    pub token: QueryToken<'a>,
    pub index: &'a dyn CodeUnitIndex,
    pub hierarchy: Option<&'a dyn TypeHierarchyProvider>,
    /// Request-local store answers for structured graph questions.
    pub relational_definitions: &'a dyn RelationalDefinitionFrontier,
}

impl JavaGraphSource<'_> {
    /// Every direct child of `owner` named `identifier`, read from the
    /// request-local relational frontier. The owner is already a structured
    /// declaration identity, so no rendered Java name is reconstructed here.
    pub fn structural_members(&self, owner: &FqName, identifier: &str) -> Vec<CodeUnit> {
        self.relational_definitions
            .structural_members(owner, identifier)
    }
}

pub(super) fn annotation_name(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    match node.kind() {
        "annotation" | "marker_annotation" => node.child_by_field_name("name"),
        _ => None,
    }
}

/// The explicit keys and implied `value` references owned by one annotation.
pub(super) fn annotation_element_references(
    node: tree_sitter::Node<'_>,
) -> Vec<(tree_sitter::Node<'_>, bool)> {
    if node.kind() != "annotation" {
        return Vec::new();
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    let children = arguments
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect::<Vec<_>>();
    if children.len() == 1 && children[0].kind() != "element_value_pair" {
        return vec![(children[0], true)];
    }
    children
        .into_iter()
        .filter_map(|child| {
            (child.kind() == "element_value_pair")
                .then(|| child.child_by_field_name("key"))
                .flatten()
                .map(|key| (key, false))
        })
        .collect()
}

pub enum AnnotationElement {
    Unique(CodeUnit),
    Missing,
    Ambiguous,
}

pub fn direct_annotation_element(
    graph: &JavaGraphSource<'_>,
    owner: &CodeUnit,
    name: &str,
) -> AnnotationElement {
    let mut matches = graph
        .structural_members(owner.fq(), name)
        .into_iter()
        .filter(|unit| {
            unit.is_function()
                && unit.source() == owner.source()
                && graph.index.parent_of(unit).as_ref() == Some(owner)
        });
    match (matches.next(), matches.next()) {
        (None, _) => AnnotationElement::Missing,
        (Some(unit), None) => AnnotationElement::Unique(unit),
        (Some(_), Some(_)) => AnnotationElement::Ambiguous,
    }
}

pub(super) struct AnnotationReferences<'a> {
    owner_terminal: &'a str,
    references: Vec<(tree_sitter::Node<'a>, bool)>,
    proof: AnnotationOwnerProof,
}

pub(super) fn annotation_references_with_proof<'a>(
    java: &dyn crate::java::graph_support::JavaSource,
    graph: &JavaGraphSource<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &'a str,
    node: tree_sitter::Node<'a>,
    interested: impl Fn(&str, &str) -> bool,
    step: &dyn Fn() -> bool,
) -> Option<AnnotationReferences<'a>> {
    let references = annotation_element_references(node);
    let terminal =
        crate::java::structural::expression_name_node(node.child_by_field_name("name")?)?;
    let owner_terminal = terminal.utf8_text(source.as_bytes()).ok()?;
    let references = references
        .into_iter()
        .filter(|(anchor, implied)| {
            let name = if *implied {
                "value"
            } else {
                anchor.utf8_text(source.as_bytes()).unwrap_or("")
            };
            interested(owner_terminal, name)
        })
        .collect::<Vec<_>>();
    if references.is_empty() {
        return None;
    }
    let proof = annotation_owner_proof(java, graph, file, source, node, step);
    Some(AnnotationReferences {
        owner_terminal,
        references,
        proof,
    })
}

#[derive(Debug, Clone, Copy)]
pub enum AnnotationGapKind {
    Incomplete,
    Blocked,
    Ambiguous,
    Unsupported,
}
#[derive(Debug)]
pub enum AnnotationOwnerProof {
    Source {
        owner: CodeUnit,
        declaration_range: brokk_bifrost_core::analyzer::model::Range,
    },
    ProvenanceOnly {
        owner: CodeUnit,
        declaration_range: brokk_bifrost_core::analyzer::model::Range,
    },
    Route {
        components: Vec<String>,
        route: Vec<String>,
        single_import: bool,
    },
    Gap {
        kind: AnnotationGapKind,
        reason: String,
    },
}
fn annotation_gap(kind: AnnotationGapKind, reason: impl Into<String>) -> AnnotationOwnerProof {
    AnnotationOwnerProof::Gap {
        kind,
        reason: reason.into(),
    }
}
pub fn annotation_owner_proof(
    java: &dyn crate::java::graph_support::JavaSource,
    graph: &JavaGraphSource<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
    annotation: tree_sitter::Node<'_>,
    step: &dyn Fn() -> bool,
) -> AnnotationOwnerProof {
    use crate::java::graph::return_type::{
        LexicalTypeResolution, java_enclosing_declaration_for_node, java_local_type_from_node,
        java_non_local_type_from_node, java_type_name_components,
    };
    use crate::java::graph_support::{
        JavaSourceTypeCandidates, java_type_parameter_in_scope,
        resolve_java_usage_type_component_candidates_in,
    };
    use crate::java::imports::{non_static_import_path, static_import_path};
    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;
    let token = graph.token;
    if !matches!(annotation.kind(), "annotation" | "marker_annotation") || annotation.has_error() {
        return annotation_gap(
            AnnotationGapKind::Unsupported,
            "range does not identify one supported annotation AST",
        );
    }
    let Some(name) = annotation.child_by_field_name("name") else {
        return annotation_gap(
            AnnotationGapKind::Unsupported,
            "annotation AST has no type name",
        );
    };
    let Some(components) = java_type_name_components(name, source) else {
        return annotation_gap(
            AnnotationGapKind::Unsupported,
            "annotation type name syntax is unsupported",
        );
    };
    if java_type_parameter_in_scope(name, source, &components[0]).is_some() {
        return annotation_gap(
            AnnotationGapKind::Blocked,
            "a type parameter shadows the annotation type name",
        );
    }
    let declaration = java_enclosing_declaration_for_node(graph.index, file, name);
    let local = declaration
        .as_ref()
        .map_or(LexicalTypeResolution::NotFound, |declaration| {
            java_local_type_from_node(java, token, file, name, declaration, &components, step)
        });
    if matches!(local, LexicalTypeResolution::Stopped) {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation proof stopped during local type resolution",
        );
    }
    if matches!(local, LexicalTypeResolution::Blocked) {
        return annotation_gap(
            AnnotationGapKind::Blocked,
            "local annotation type resolution is blocked",
        );
    }
    // A member type inherited by an enclosing class shadows outer lexical
    // types and every import. The non-local helper does not search that tier,
    // so prove it empty before trusting a lexical or import answer.
    if let Some(reason) = return_type::annotation_owner_doubt(
        java,
        graph,
        file,
        name,
        &components[0],
        matches!(local, LexicalTypeResolution::Resolved(_)),
        step,
    ) {
        return annotation_gap(AnnotationGapKind::Incomplete, reason);
    }
    let lexical = match local {
        LexicalTypeResolution::NotFound => {
            declaration.map_or(LexicalTypeResolution::NotFound, |declaration| {
                java_non_local_type_from_node(
                    java,
                    token,
                    graph,
                    file,
                    name,
                    declaration,
                    &components,
                )
            })
        }
        resolution => resolution,
    };
    let mut provenance_only = false;
    let unit = match lexical {
        LexicalTypeResolution::Resolved(unit) => unit,
        LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => {
            return annotation_gap(
                AnnotationGapKind::Blocked,
                "lexical annotation type resolution is blocked",
            );
        }
        LexicalTypeResolution::NotFound => {
            // A static type-import route needs member-type proof, not a
            // value lookup or a same-spelled ordinary import.
            let imports = java.import_info_of(token, file);
            if imports.iter().any(|import| {
                static_import_path(import).is_some()
                    && (import.is_wildcard
                        || import.identifier.as_deref() == components.first().map(String::as_str))
            }) {
                return annotation_gap(
                    AnnotationGapKind::Incomplete,
                    "static annotation type-import proof unavailable",
                );
            }
            let file_types = java
                .top_level_declarations(file)
                .into_iter()
                .filter(|unit| unit.is_class() && unit.identifier() == components[0])
                .collect::<Vec<_>>();
            if file_types.len() > 1
                || (!file_types.is_empty()
                    && imports.iter().any(|import| {
                        !import.is_wildcard
                            && non_static_import_path(import).is_some()
                            && import.identifier.as_deref() == Some(components[0].as_str())
                    }))
            {
                return annotation_gap(
                    AnnotationGapKind::Ambiguous,
                    format!(
                        "annotation file type/import binding conflict: {file_types:?}, imports: {imports:?}"
                    ),
                );
            }
            if components.len() > 1 && !file_types.is_empty() {
                // The head is a same-file type, so the name is a
                // member-type route the lexical tier did not close.
                return annotation_gap(
                    AnnotationGapKind::Incomplete,
                    format!("qualified annotation head is a same-file type: {file_types:?}"),
                );
            }
            let candidates = if components.len() == 1 && !file_types.is_empty() {
                JavaSourceTypeCandidates::Resolved(file_types.into_iter().next().unwrap())
            } else {
                resolve_java_usage_type_component_candidates_in(
                    java,
                    token,
                    graph.relational_definitions,
                    file,
                    &components,
                )
            };
            match candidates {
                JavaSourceTypeCandidates::Resolved(unit) => {
                    provenance_only = components.len() > 1;
                    unit
                }
                JavaSourceTypeCandidates::Ambiguous(candidates) => {
                    return annotation_gap(
                        AnnotationGapKind::Ambiguous,
                        format!("annotation type candidates are ambiguous: {candidates:?}"),
                    );
                }
                JavaSourceTypeCandidates::Incomplete(candidates) => {
                    return annotation_gap(
                        AnnotationGapKind::Incomplete,
                        format!(
                            "annotation dependency route or candidate coverage is incomplete: {candidates:?}"
                        ),
                    );
                }
                JavaSourceTypeCandidates::Route(route) => {
                    let route_kind = imports.iter().any(|import| {
                        !import.is_wildcard
                            && non_static_import_path(import).is_some()
                            && import.identifier.as_deref() == Some(components[0].as_str())
                    });
                    return AnnotationOwnerProof::Route {
                        components,
                        route,
                        single_import: route_kind,
                    };
                }
                JavaSourceTypeCandidates::Unresolved => {
                    return annotation_gap(
                        AnnotationGapKind::Incomplete,
                        "annotation type has no source declaration or authenticated external artifact",
                    );
                }
            }
        }
    };
    if !java.has_complete_symbol_lookup_index() {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "Java declaration coverage is incomplete",
        );
    }
    if unit.is_synthetic() {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "synthetic annotation declaration lacks exact artifact proof",
        );
    }
    let Some(declaring) = java.prepared_syntax(token, unit.source()) else {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation declaration snapshot unavailable",
        );
    };
    let Some(declaration) = declaring.declaration_node(&unit) else {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation declaration AST identity unavailable",
        );
    };
    if declaration.kind() != "annotation_type_declaration" || declaration.has_error() {
        return annotation_gap(
            AnnotationGapKind::Unsupported,
            "resolved declaration is not an annotation type",
        );
    }
    let PreparedSyntaxSource::Indexed(index) = declaring.backing() else {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation declaration is not source indexed",
        );
    };
    let Some(ranges) = index.declaration_ranges(&unit) else {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation declaration range unavailable",
        );
    };
    let Some(range) = ranges.iter().find(|range| {
        range.start_byte == declaration.start_byte() && range.end_byte == declaration.end_byte()
    }) else {
        return annotation_gap(
            AnnotationGapKind::Incomplete,
            "annotation declaration range does not match its AST",
        );
    };
    if provenance_only {
        AnnotationOwnerProof::ProvenanceOnly {
            owner: unit,
            declaration_range: *range,
        }
    } else {
        AnnotationOwnerProof::Source {
            owner: unit,
            declaration_range: *range,
        }
    }
}
