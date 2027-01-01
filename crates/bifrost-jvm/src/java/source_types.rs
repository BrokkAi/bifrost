//! Source-owned Java type syntax and declaration properties.
//!
//! The primary declaration walk calls this collector while the tree-sitter
//! tree is live. The resulting rows keep only source handles and bounded
//! structured type shapes; no parser node or query-specific resolution is
//! retained.

use brokk_bifrost_core::analyzer::java_facts::{
    JavaAnonymousReturnEntry, JavaAnonymousReturnFact, JavaAnonymousReturnStatus,
    JavaCallableReturnFact, JavaLocalTypeFact, JavaSourceFacts, JavaSourceTypeId,
    JavaTypeParameterFact, JavaTypeSyntaxFact, JavaTypeSyntaxShape,
};
use brokk_bifrost_core::analyzer::model::StructuredTypeName;
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceOccurrenceId,
    SourceOccurrenceProvenance, SourceOccurrenceSink,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::Node;

use super::declarations::spread_parameter_type_node;
use super::graph::return_type::{is_java_local_class_scope_node, java_type_name_components};
use super::graph_support::{
    java_declared_type_parameters, java_has_anonymous_class_body, java_type_argument_nodes,
    java_type_parameter_bounds, java_type_parameter_in_scope, java_type_parameter_name,
    java_type_parameter_name_node,
};

#[derive(Default)]
pub(crate) struct JavaSourceTypeCollector {
    facts: JavaSourceFacts,
    complete: Vec<bool>,
    // Native lowering still visits the AST children of a recovered application.
    // Its unusable base must not enter the published source arena as a Generic.
    recovered_generics: HashMap<JavaSourceTypeId, JavaTypeSyntaxShape>,
    by_occurrence: HashMap<SourceOccurrenceId, JavaSourceTypeId>,
    inferred_occurrences: HashSet<SourceOccurrenceId>,
    parameter_declarations: HashMap<usize, SourceDeclarationId>,
    parameter_rows: HashSet<(SourceDeclarationId, u32)>,
    callable_rows: HashSet<SourceDeclarationId>,
    local_rows: HashSet<SourceDeclarationId>,
    anonymous_rows: HashSet<SourceDeclarationId>,
    declaration_owners: HashSet<(SourceDeclarationId, SourceDeclarationId)>,
}

impl JavaSourceTypeCollector {
    pub(crate) fn record_type(
        &mut self,
        node: Node<'_>,
        source: &str,
        sink: &mut dyn SourceOccurrenceSink,
    ) -> JavaSourceTypeId {
        let occurrence = sink.intern_node(node);
        if let Some(id) = self.by_occurrence.get(&occurrence).copied() {
            return id;
        }
        let mut frames = vec![JavaTypeFrame::Visit(node)];
        let mut scheduled = HashSet::default();
        while let Some(frame) = frames.pop() {
            match frame {
                JavaTypeFrame::Visit(current) => {
                    let occurrence = sink.intern_node(current);
                    if self.by_occurrence.contains_key(&occurrence) || !scheduled.insert(occurrence)
                    {
                        continue;
                    }
                    match java_type_children(current) {
                        JavaTypeChildren::Generic { base, arguments } => {
                            let visits = arguments
                                .iter()
                                .rev()
                                .copied()
                                .map(JavaTypeFrame::Visit)
                                .collect::<Vec<_>>();
                            frames.push(JavaTypeFrame::FinishGeneric { current, arguments });
                            frames.extend(visits);
                            frames.push(JavaTypeFrame::Visit(base));
                        }
                        JavaTypeChildren::Array {
                            element,
                            dimensions,
                        } => {
                            frames.push(JavaTypeFrame::FinishWrapper {
                                current,
                                element_node: element,
                                kind: JavaTypeWrapperKind::Array { dimensions },
                            });
                            frames.push(JavaTypeFrame::Visit(element));
                        }
                        JavaTypeChildren::Annotated { element } => {
                            frames.push(JavaTypeFrame::FinishWrapper {
                                current,
                                element_node: element,
                                kind: JavaTypeWrapperKind::Annotated,
                            });
                            frames.push(JavaTypeFrame::Visit(element));
                        }
                        JavaTypeChildren::Leaf => {
                            if let Some(qualifier) = java_generic_qualifier(current) {
                                frames.push(JavaTypeFrame::FinishQualified { current, qualifier });
                                frames.push(JavaTypeFrame::Visit(qualifier));
                            } else {
                                self.finish_java_type_leaf(current, None, source, sink);
                            }
                        }
                    }
                }
                JavaTypeFrame::FinishQualified { current, qualifier } => {
                    let qualifier_occurrence = sink.intern_node(qualifier);
                    let Some(id) = self.by_occurrence.get(&qualifier_occurrence).copied() else {
                        self.push_unknown_java_type(sink.intern_node(current));
                        continue;
                    };
                    if !matches!(
                        self.facts.types[id.index()].shape,
                        JavaTypeSyntaxShape::Generic { .. }
                    ) || qualifier.start_byte() != current.start_byte()
                        || qualifier.end_byte() >= current.end_byte()
                    {
                        self.push_unknown_java_type(sink.intern_node(current));
                        continue;
                    }
                    self.finish_java_type_leaf(current, Some(id), source, sink);
                }
                JavaTypeFrame::FinishGeneric { current, arguments } => {
                    let occurrence = sink.intern_node(current);
                    let Some(base_node) = current
                        .child_by_field_name("type")
                        .or_else(|| java_named_type_child(current))
                    else {
                        self.push_unknown_java_type(occurrence);
                        continue;
                    };
                    let base_occurrence = sink.intern_node(base_node);
                    let Some(base) = self.by_occurrence.get(&base_occurrence).copied() else {
                        self.push_unknown_java_type(occurrence);
                        continue;
                    };
                    let mut argument_ids = Vec::with_capacity(arguments.len());
                    let mut all_arguments_captured = true;
                    for argument in &arguments {
                        let argument_occurrence = sink.intern_node(*argument);
                        let Some(argument_id) =
                            self.by_occurrence.get(&argument_occurrence).copied()
                        else {
                            all_arguments_captured = false;
                            break;
                        };
                        argument_ids.push(argument_id);
                    }
                    if !all_arguments_captured {
                        self.push_unknown_java_type(occurrence);
                        continue;
                    }
                    let application = JavaTypeSyntaxShape::Generic {
                        base,
                        arguments: argument_ids,
                    };
                    if matches!(
                        self.facts.types[base.index()].shape,
                        JavaTypeSyntaxShape::Named { .. }
                    ) && base_node.start_byte() == current.start_byte()
                        && base_node.end_byte() < current.end_byte()
                        && base_node.end_byte() <= arguments[0].start_byte()
                    {
                        self.push_java_type(occurrence, application);
                    } else {
                        let id = self.push_unknown_java_type(occurrence);
                        self.recovered_generics.insert(id, application);
                    }
                }
                JavaTypeFrame::FinishWrapper {
                    current,
                    element_node,
                    kind,
                } => {
                    let occurrence = sink.intern_node(current);
                    let element_occurrence = sink.intern_node(element_node);
                    let Some(element) = self.by_occurrence.get(&element_occurrence).copied() else {
                        self.push_unknown_java_type(occurrence);
                        continue;
                    };
                    self.push_java_type(
                        occurrence,
                        match kind {
                            JavaTypeWrapperKind::Array { dimensions } => {
                                JavaTypeSyntaxShape::Array {
                                    element,
                                    dimensions,
                                }
                            }
                            JavaTypeWrapperKind::Annotated => {
                                JavaTypeSyntaxShape::Annotated(element)
                            }
                        },
                    );
                }
            }
        }
        self.by_occurrence
            .get(&occurrence)
            .copied()
            .expect("the requested Java source type was captured")
    }

    /// Declare all parameters before interpreting any of their bounds. This
    /// makes a self-bound (`T extends Field<T>`) and nested shadowing use the
    /// same source declaration IDs as later callable returns.
    pub(crate) fn record_type_parameters(
        &mut self,
        owner_node: Node<'_>,
        owner: SourceDeclarationId,
        source: &str,
        sink: &mut PrimarySourceFactCollector<'_>,
    ) {
        let parameters = java_declared_type_parameters(owner_node);
        for parameter in &parameters {
            let Some(name_node) = java_type_parameter_name_node(*parameter) else {
                continue;
            };
            let occurrence = sink.intern_node(*parameter);
            let name_occurrence = sink.intern_node(name_node);
            let declaration = sink.declare(occurrence, Some(name_occurrence));
            if let Some(previous) = self
                .parameter_declarations
                .insert(parameter.id(), declaration)
            {
                assert_eq!(previous, declaration);
            }
        }

        for (ordinal, parameter) in parameters.into_iter().enumerate() {
            let Some(name_node) = java_type_parameter_name_node(parameter) else {
                continue;
            };
            let Some(declaration) = self.parameter_declarations.get(&parameter.id()).copied()
            else {
                continue;
            };
            let name = java_type_parameter_name(parameter, source)
                .expect("a Java type-parameter name node has source text")
                .trim();
            if name.is_empty() {
                continue;
            }
            let ordinal = u32::try_from(ordinal).expect("Java type-parameter ordinal fits u32");
            if !self.parameter_rows.insert((owner, ordinal)) {
                continue;
            }
            let bounds = java_type_parameter_bounds(parameter)
                .into_iter()
                .map(|bound| self.record_type(bound, source, sink))
                .collect();
            self.facts.type_parameters.push(JavaTypeParameterFact {
                owner,
                ordinal,
                declaration,
                name: name.to_string(),
                bounds,
            });
            assert_eq!(
                name_node,
                java_type_parameter_name_node(parameter)
                    .expect("the captured type-parameter name remains present")
            );
        }
    }

    pub(crate) fn record_callable(
        &mut self,
        node: Node<'_>,
        callable: SourceDeclarationId,
        source: &str,
        sink: &mut PrimarySourceFactCollector<'_>,
    ) {
        self.record_type_parameters(node, callable, source, sink);
        let return_type = if node.kind() == "spread_parameter" {
            Some(node)
        } else {
            node.child_by_field_name("type")
        }
        .map(|type_node| self.record_type(type_node, source, sink));
        let trailing_dimensions = node.child_by_field_name("dimensions");
        let return_type = match (return_type, trailing_dimensions) {
            (Some(element), Some(dimensions)) => {
                let mut cursor = dimensions.walk();
                let count = dimensions
                    .children(&mut cursor)
                    .filter(|child| child.kind() == "[")
                    .count();
                assert!(count > 0, "Java dimensions contain at least one bracket");
                // The type and trailing brackets are disjoint AST children.
                // Their covering source span excludes the default value.
                let type_node = node
                    .child_by_field_name("type")
                    .expect("captured return type");
                let occurrence = sink.intern_subspan_bytes(
                    type_node.start_byte(),
                    dimensions.end_byte(),
                    SourceOccurrenceProvenance::ExplicitSubspan,
                );
                Some(self.push_java_type(
                    occurrence,
                    JavaTypeSyntaxShape::Array {
                        element,
                        dimensions: u32::try_from(count).expect("Java array dimensions fit u32"),
                    },
                ))
            }
            (ty, _) => ty,
        };
        if self.callable_rows.insert(callable) {
            self.facts.callable_returns.push(JavaCallableReturnFact {
                callable,
                ty: return_type,
            });
        }
        self.record_anonymous_returns(node, callable, source, sink);
    }

    pub(crate) fn record_local_type(
        &mut self,
        declaration_node: Node<'_>,
        declaration: SourceDeclarationId,
        sink: &mut dyn SourceOccurrenceSink,
    ) {
        if !self.local_rows.insert(declaration) {
            return;
        }
        let mut current = declaration_node.parent();
        while let Some(node) = current {
            if is_java_class_like_kind(node.kind()) || is_java_synthetic_class_body(node) {
                self.local_rows.remove(&declaration);
                return;
            }
            if is_java_local_class_scope_node(node.kind()) {
                self.facts.local_types.push(JavaLocalTypeFact {
                    declaration,
                    lexical_scope: sink.intern_node(node),
                });
                return;
            }
            current = node.parent();
        }
        // A caller only asks for local classes. If the grammar gives one no
        // lexical scope, retain no fabricated scope fact.
        self.local_rows.remove(&declaration);
    }

    pub(crate) fn record_declaration_owner(
        &mut self,
        declaration: SourceDeclarationId,
        owner: SourceDeclarationId,
    ) {
        if self.declaration_owners.insert((declaration, owner)) {
            self.facts.declaration_owners.push((declaration, owner));
        }
    }

    pub(crate) fn shape(&self, id: JavaSourceTypeId) -> Option<&JavaTypeSyntaxShape> {
        let fact = self.facts.types.get(id.index())?;
        Some(self.recovered_generics.get(&id).unwrap_or(&fact.shape))
    }

    pub(crate) fn is_inferred_type(&self, id: JavaSourceTypeId) -> bool {
        self.facts
            .types
            .get(id.index())
            .is_some_and(|fact| self.inferred_occurrences.contains(&fact.occurrence))
    }

    pub(crate) fn finish(self) -> JavaSourceFacts {
        self.facts
    }
}

enum JavaTypeFrame<'tree> {
    Visit(Node<'tree>),
    FinishQualified {
        current: Node<'tree>,
        qualifier: Node<'tree>,
    },
    FinishGeneric {
        current: Node<'tree>,
        arguments: Vec<Node<'tree>>,
    },
    FinishWrapper {
        current: Node<'tree>,
        element_node: Node<'tree>,
        kind: JavaTypeWrapperKind,
    },
}

#[derive(Clone, Copy)]
enum JavaTypeWrapperKind {
    Array { dimensions: u32 },
    Annotated,
}

enum JavaTypeChildren<'tree> {
    Generic {
        base: Node<'tree>,
        arguments: Vec<Node<'tree>>,
    },
    Array {
        element: Node<'tree>,
        dimensions: u32,
    },
    Annotated {
        element: Node<'tree>,
    },
    Leaf,
}

pub(super) fn java_named_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|child| {
        !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind())
            && !matches!(
                child.kind(),
                "type_arguments" | "annotation" | "marker_annotation"
            )
    })
}

// A generic prefix owns its own base and arguments, including any earlier
// generic prefix. Walk past plain name segments only.
fn java_generic_qualifier(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "scoped_type_identifier" {
        node = java_named_type_child(node)?;
        while node.kind() == "annotated_type" {
            node = java_named_type_child(node)?;
        }
        if node.kind() == "generic_type" {
            return Some(node);
        }
    }
    None
}

fn java_type_children(node: Node<'_>) -> JavaTypeChildren<'_> {
    match node.kind() {
        "generic_type" => {
            let base = node
                .child_by_field_name("type")
                .or_else(|| java_named_type_child(node));
            let Some(base) = base else {
                return JavaTypeChildren::Leaf;
            };
            let arguments = java_type_argument_nodes(node);
            if arguments.is_empty() {
                JavaTypeChildren::Leaf
            } else {
                JavaTypeChildren::Generic { base, arguments }
            }
        }
        "spread_parameter" => match spread_parameter_type_node(node) {
            Some(element) => JavaTypeChildren::Array {
                element,
                dimensions: 1,
            },
            None => JavaTypeChildren::Leaf,
        },
        "array_type" => {
            let Some(element) = node.child_by_field_name("element") else {
                return JavaTypeChildren::Leaf;
            };
            let Some(dimensions) = node.child_by_field_name("dimensions") else {
                return JavaTypeChildren::Leaf;
            };
            let mut cursor = dimensions.walk();
            let count = dimensions
                .children(&mut cursor)
                .filter(|child| child.kind() == "[")
                .count();
            let dimensions = u32::try_from(count).expect("Java array dimensions fit u32");
            assert!(dimensions > 0, "Java array type has at least one dimension");
            JavaTypeChildren::Array {
                element,
                dimensions,
            }
        }
        "annotated_type" => {
            let mut cursor = node.walk();
            let mut types = node.named_children(&mut cursor).filter(|child| {
                !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind())
                    && !matches!(child.kind(), "annotation" | "marker_annotation")
            });
            match (types.next(), types.next()) {
                (Some(element), None) => JavaTypeChildren::Annotated { element },
                _ => JavaTypeChildren::Leaf,
            }
        }
        _ => JavaTypeChildren::Leaf,
    }
}

impl JavaSourceTypeCollector {
    fn finish_java_type_leaf(
        &mut self,
        node: Node<'_>,
        qualifier: Option<JavaSourceTypeId>,
        source: &str,
        sink: &mut dyn SourceOccurrenceSink,
    ) {
        let occurrence = sink.intern_node(node);
        let shape = match node.kind() {
            "integral_type" | "floating_point_type" | "boolean_type" | "void_type" => {
                JavaTypeSyntaxShape::NonNominal
            }
            "type_identifier" | "identifier" | "scoped_type_identifier" | "scoped_identifier" => {
                if node
                    .utf8_text(source.as_bytes())
                    .is_ok_and(|text| text.trim() == "var")
                    // A segment of a qualified name never denotes local type inference.
                    && !node.parent().is_some_and(|parent| parent.kind() == "scoped_type_identifier")
                {
                    assert!(self.inferred_occurrences.insert(occurrence));
                    JavaTypeSyntaxShape::Unknown
                } else {
                    if node.has_error() || node.start_byte() == node.end_byte() {
                        self.push_unknown_java_type(occurrence);
                        return;
                    }
                    let Some(path) = java_type_name_components(node, source) else {
                        self.push_unknown_java_type(occurrence);
                        return;
                    };
                    let Some(scope) = java_lexical_scope(node, source) else {
                        self.push_unknown_java_type(occurrence);
                        return;
                    };
                    let single_name = (path.len() == 1).then(|| path[0].clone());
                    let Some(name) = StructuredTypeName::new(path, scope, false) else {
                        self.push_unknown_java_type(occurrence);
                        return;
                    };
                    // A qualified name's terminal component is a type name, never
                    // a local type-parameter use. Only a single leaf can bind.
                    let parameter = single_name.as_deref().and_then(|name| {
                        java_type_parameter_in_scope(node, source, name).and_then(|parameter| {
                            self.parameter_declarations.get(&parameter.id()).copied()
                        })
                    });
                    JavaTypeSyntaxShape::Named {
                        name,
                        qualifier,
                        parameter,
                    }
                }
            }
            // `var`, wildcard, and all richer Java type forms are not a
            // nominal receiver identity for this bounded source family.
            _ => JavaTypeSyntaxShape::Unknown,
        };
        self.push_java_type(occurrence, shape);
    }

    fn push_unknown_java_type(&mut self, occurrence: SourceOccurrenceId) -> JavaSourceTypeId {
        self.push_java_type(occurrence, JavaTypeSyntaxShape::Unknown)
    }

    fn push_java_type(
        &mut self,
        occurrence: SourceOccurrenceId,
        shape: JavaTypeSyntaxShape,
    ) -> JavaSourceTypeId {
        if let Some(id) = self.by_occurrence.get(&occurrence).copied() {
            return id;
        }
        let id = JavaSourceTypeId::try_from_index(self.facts.types.len())
            .expect("Java source type ids must fit in a u32");
        self.complete.push(shape.nominally_complete(&self.complete));
        self.facts
            .types
            .push(JavaTypeSyntaxFact { occurrence, shape });
        assert!(self.by_occurrence.insert(occurrence, id).is_none());
        id
    }
}

fn java_lexical_scope(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    let mut scope = Vec::new();
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if is_java_class_like_kind(ancestor.kind()) {
            let name = ancestor.child_by_field_name("name")?;
            let text = name.utf8_text(source.as_bytes()).ok()?.trim();
            if text.is_empty() {
                return None;
            }
            scope.push(text.to_string());
        }
        current = ancestor.parent();
    }
    scope.reverse();
    Some(scope)
}

fn is_java_class_like_kind(kind: &str) -> bool {
    super::declarations::is_class_like_declaration_kind(kind)
}

pub(crate) fn is_java_synthetic_class_body(node: Node<'_>) -> bool {
    node.kind() == "class_body"
        && node.parent().is_some_and(|parent| {
            matches!(
                parent.kind(),
                "object_creation_expression" | "enum_constant"
            )
        })
}

/// Returns beneath another type or lambda belong to that nested scope.
pub(crate) fn is_java_nested_return_scope(node: Node<'_>) -> bool {
    is_java_class_like_kind(node.kind())
        || is_java_synthetic_class_body(node)
        || node.kind() == "lambda_expression"
}

impl JavaSourceTypeCollector {
    fn record_anonymous_returns(
        &mut self,
        method: Node<'_>,
        callable: SourceDeclarationId,
        source: &str,
        sink: &mut dyn SourceOccurrenceSink,
    ) {
        if !self.anonymous_rows.insert(callable) {
            return;
        }
        let Some(body) = method.child_by_field_name("body") else {
            self.facts.anonymous_returns.push(JavaAnonymousReturnFact {
                callable,
                status: JavaAnonymousReturnStatus::Unknown,
                returns: Vec::new(),
            });
            return;
        };
        let mut stack = vec![body];
        let mut returns = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "return_statement" {
                let Some(value) = node.child_by_field_name("value").or_else(|| {
                    node.named_children(&mut node.walk()).find(|child| {
                        !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind())
                    })
                }) else {
                    returns.clear();
                    break;
                };
                if value.kind() != "object_creation_expression"
                    || !java_has_anonymous_class_body(value)
                {
                    returns.clear();
                    break;
                }
                let Some(type_node) = value.child_by_field_name("type") else {
                    returns.clear();
                    break;
                };
                let declared_type = self.record_type(type_node, source, sink);
                if !self.complete[declared_type.index()] {
                    returns.clear();
                    break;
                }
                returns.push(JavaAnonymousReturnEntry {
                    return_occurrence: sink.intern_node(node),
                    object_creation_occurrence: sink.intern_node(value),
                    declared_type,
                });
                continue;
            }
            if is_java_nested_return_scope(node) {
                continue;
            }
            let mut cursor = node.walk();
            let mut children = node.named_children(&mut cursor).collect::<Vec<_>>();
            children.reverse();
            stack.extend(children);
        }
        let status = if returns.is_empty() {
            JavaAnonymousReturnStatus::Unknown
        } else {
            JavaAnonymousReturnStatus::AllAnonymous
        };
        self.facts.anonymous_returns.push(JavaAnonymousReturnFact {
            callable,
            status,
            returns,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "d5886539d3ef: quicksilver round 5 on brokk-bifrost-jvm: local type returns polluted enclosing method facts"
    )]
    fn anonymous_returns_exclude_local_type_methods() {
        for local in [
            "class Local { Object inner() { return null; } }",
            "Object local = new Object() { Object inner() { return null; } };",
            "java.util.function.Supplier<Object> local = () -> { return null; };",
            "interface Local { default Object inner() { return null; } }",
            "record Local() { Object inner() { return null; } }",
            "enum Local { A; Object inner() { return null; } }",
            // Annotation declarations are accepted by the parser during editing,
            // even where Java's local-declaration rules reject them.
            "@interface Local { Object inner() default 1; }",
        ] {
            let source =
                format!("class Outer {{ Object outer() {{ {local} return new Object() {{}}; }} }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_java::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let method = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .child_by_field_name("body")
                .unwrap()
                .named_child(0)
                .unwrap();
            let mut sink = PrimarySourceFactCollector::new(&source);
            let occurrence = sink.intern_node(method);
            let callable = sink.declare(occurrence, None);
            let mut collector = JavaSourceTypeCollector::default();
            collector.record_anonymous_returns(method, callable, &source, &mut sink);
            let fact = &collector.facts.anonymous_returns[0];
            assert_eq!(
                fact.status,
                JavaAnonymousReturnStatus::AllAnonymous,
                "{local}"
            );
            assert_eq!(fact.returns.len(), 1, "{local}");
        }
    }
}

#[cfg(test)]
mod local_type_scope_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#23636: a local class under a switch case label persisted the enclosing method block as its lexical scope"
    )]
    fn switch_group_local_classes_persist_their_statement_group_scope() {
        let source = "class Outer { void m(int k) { switch (k) { \
            case 1: class GroupLocal {} break; \
            case 2: case 3: class SharedGroup {} break; \
            default: class DefaultLocal {} } } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error(), "{source}");

        let mut locals = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "class_declaration" && node.parent() != Some(tree.root_node()) {
                let name = node.child_by_field_name("name").unwrap();
                locals.push((name.utf8_text(source.as_bytes()).unwrap(), node));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        locals.sort_by_key(|(_, node)| node.start_byte());

        let mut sink = PrimarySourceFactCollector::new(source);
        let mut collector = JavaSourceTypeCollector::default();
        let mut expected = Vec::new();
        for (name, node) in &locals {
            let declaration = sink.declare_node(*node, node.child_by_field_name("name"));
            collector.record_local_type(*node, declaration, &mut sink);
            let group = node.parent().unwrap();
            assert_eq!(group.kind(), "switch_block_statement_group", "{name}");
            expected.push((
                *name,
                group.utf8_text(source.as_bytes()).unwrap(),
                declaration,
                sink.intern_node(group),
            ));
        }
        // tree-sitter-java parses `case 2: case 3:` as an empty `case 2:`
        // group followed by the group holding the class. A local class scope
        // starts at its declaration, so the rest of that second group is the
        // whole JLS 6.3 scope of the shared group.
        assert_eq!(
            expected
                .iter()
                .map(|(name, group, ..)| (*name, *group))
                .collect::<Vec<_>>(),
            [
                ("GroupLocal", "case 1: class GroupLocal {} break;"),
                ("SharedGroup", "case 3: class SharedGroup {} break;"),
                ("DefaultLocal", "default: class DefaultLocal {}"),
            ]
        );
        let persisted = collector
            .facts
            .local_types
            .iter()
            .map(|fact| (fact.declaration, fact.lexical_scope))
            .collect::<Vec<_>>();
        assert_eq!(
            persisted,
            expected
                .iter()
                .map(|(_, _, declaration, scope)| (*declaration, *scope))
                .collect::<Vec<_>>()
        );
    }
}
