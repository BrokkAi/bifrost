//! Scala-declared scalar types and literal helpers for semantic analysis.

use brokk_bifrost_jvm::scala::supertypes::scala_type_lookup_segments;

use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;

use brokk_bifrost_analysis::analyzer::declared_scalar::binding_nodes;
use brokk_bifrost_analysis::analyzer::semantic::{ProcedureHandle, SemanticValueKind, ValueId};

use crate::analyzer::jvm::name_scopes::NameScopes;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::tree_walk::subtree_contains;
use brokk_bifrost_core::analyzer::tree_walk::{
    first_named_child_matching, has_child_of_kind as has_direct_token,
};
use brokk_bifrost_jvm::scala::graph::syntax::scala_literal_type_name;
use tree_sitter::Node;

/// The name whose binding could redirect a nominal scalar path.
enum Anchor<'a> {
    Bare(&'a str),
    RelativeScala(&'a str),
    Rooted,
}

fn builtin_scalar_path<'a>(segments: &[&'a str]) -> Option<(Anchor<'a>, DeclaredScalarType)> {
    let (anchor, name) = match segments {
        [name] => (Anchor::Bare(name), *name),
        [qualifier @ "scala", name] => (Anchor::RelativeScala(qualifier), *name),
        ["_root_", "scala", name] => (Anchor::Rooted, *name),
        _ => return None,
    };
    Some((anchor, scala_scalar_type_for_primitive_name(name)?))
}

fn may_bind_qualifier(node: Node<'_>, source: &str) -> bool {
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole::*;
    use brokk_bifrost_jvm::scala::structural::scala_occurrence_role;

    // private[scala] and protected[scala] name an existing scope.
    if node
        .parent()
        .is_some_and(|parent| parent.kind() == "access_qualifier")
    {
        return false;
    }
    // ValueReference is the fallback even for unrecognized binders such
    // as a self alias or the lambda start of a colon argument.
    match scala_occurrence_role(node, source) {
        Some(PathSegment | ReceiverPosition | MemberPosition | TypeOperand | LabelOrKey) => false,
        Some(
            ValueReference | PatternPosition | CalleePosition | DeclarationName | Binder
            | ImportTarget | ImportAlias | GeneratedSource | GlobalDirective | NonlocalDirective,
        )
        | None => true,
    }
}

#[derive(Default)]
pub(super) struct ScalaScalarShadows(NameScopes);

impl ScalaScalarShadows {
    fn record_type(&mut self, name: &str, range: std::ops::Range<usize>) {
        if scala_scalar_type_for_primitive_name(name).is_some() {
            self.0.record(name, range);
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.0.retained_bytes()
    }

    pub(super) fn collect(prepared: &PreparedSyntaxTree) -> Self {
        let Ok(shadows) =
            Self::collect_charged(prepared, &mut || Ok::<_, std::convert::Infallible>(()));
        shadows
    }

    /// Collect with `charge` called once before each visited node, so
    /// lowering can stop this walk on its work budget or cancellation.
    pub(super) fn collect_charged<Stop>(
        prepared: &PreparedSyntaxTree,
        charge: &mut impl FnMut() -> Result<(), Stop>,
    ) -> Result<Self, Stop> {
        use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_named_tree_preorder};
        let source = prepared.source();
        let root = prepared.tree().root_node();
        let mut shadows = Self::default();
        // Only the finite set of scalar names declared as ordinary members
        // needs propagation. Never infer that a parent is unrelated from its
        // spelling: aliases, mixins and external parents can hide the edge.
        let mut member_names = Vec::new();
        let mut open_scopes = Vec::new();
        let mut relative_imports = Vec::new();
        let mut chained_package = false;
        let text = |node: Node<'_>| source[node.byte_range()].trim_matches('`');
        try_walk_named_tree_preorder(root, true, |node| {
            charge()?;
            let Some(parent) = node.parent() else {
                return Ok(WalkControl::Continue);
            };
            match node.kind() {
                // Package objects can publish inherited members to the whole
                // package. Predef can expose them by implicit import.
                "package_object" => open_scopes.push(root.byte_range()),
                "object_definition"
                    if node
                        .child_by_field_name("name")
                        .is_some_and(|name| matches!(text(name), "Predef" | "package")) =>
                {
                    open_scopes.push(root.byte_range());
                }
                "extends_clause" | "self_type" => open_scopes.push(parent.byte_range()),
                "with_template_body" | "refinement" | "structural_type" => {
                    open_scopes.push(node.byte_range());
                }
                "template_body"
                    if matches!(parent.kind(), "instance_expression" | "given_definition") =>
                {
                    open_scopes.push(parent.byte_range());
                }
                "type_parameters" => {
                    let mut cursor = node.walk();
                    for parameter in node.named_children(&mut cursor) {
                        let name = match parameter.kind() {
                            "identifier" | "operator_identifier" => parameter,
                            "covariant_type_parameter"
                            | "contravariant_type_parameter"
                            | "type_lambda" => {
                                let Some(name) = parameter.child_by_field_name("name") else {
                                    continue;
                                };
                                name
                            }
                            _ => continue,
                        };
                        shadows.record_type(text(name), parent.byte_range());
                    }
                }
                "class_definition" | "trait_definition" | "full_enum_case" | "enum_definition"
                | "type_definition" | "type_declaration" => {
                    if let Some(name) = node.child_by_field_name("name").map(text)
                        && scala_scalar_type_for_primitive_name(name).is_some()
                    {
                        let scope = if matches!(parent.kind(), "block" | "indented_block") {
                            parent
                        } else if !root.has_error()
                            && matches!(parent.kind(), "template_body" | "enum_body")
                            && let Some(owner) = parent.parent()
                            && matches!(
                                owner.kind(),
                                "class_definition"
                                    | "trait_definition"
                                    | "object_definition"
                                    | "enum_definition"
                            )
                        {
                            if !member_names.contains(&name) {
                                member_names.push(name);
                            }
                            owner
                        } else {
                            root
                        };
                        shadows.0.record(name, scope.byte_range());
                    }
                }
                "package_clause" => {
                    // A bodyless top-level package encloses later clauses too.
                    let anchored = parent == root && !chained_package;
                    if parent == root && node.child_by_field_name("body").is_none() {
                        chained_package = true;
                    }
                    if let Some(path) = node.child_by_field_name("name") {
                        let mut cursor = path.walk();
                        if path
                            .named_children(&mut cursor)
                            .filter(|segment| !segment.is_extra())
                            .skip(usize::from(anchored))
                            .any(|segment| text(segment) == "scala")
                        {
                            shadows.0.record("scala", root.byte_range());
                        }
                    }
                }
                "package_identifier" => return Ok(WalkControl::SkipChildren),
                "identifier" | "operator_identifier" | "type_identifier"
                    if text(node) == "scala" && may_bind_qualifier(node, source) =>
                {
                    shadows.0.record("scala", root.byte_range());
                }
                "import_declaration" | "export_declaration" => {
                    let export = node.kind() == "export_declaration";
                    let scope = if export {
                        root.byte_range()
                    } else {
                        node.start_byte()..parent.end_byte()
                    };
                    // ImportInfo omits exclusions and flattens comma-separated
                    // paths. Keep the grammar's separate selector groups here.
                    let mut cursor = node.walk();
                    let children = node
                        .children(&mut cursor)
                        .filter(|c| !c.is_extra())
                        .collect::<Vec<_>>();
                    for group in children.split(|child| child.kind() == ",") {
                        let Some(last) = group.last() else { continue };
                        let mut path = group
                            .iter()
                            .filter(|c| matches!(c.kind(), "identifier" | "operator_identifier"))
                            .copied()
                            .map(text)
                            .collect::<Vec<_>>();
                        if matches!(last.kind(), "identifier" | "operator_identifier") {
                            path.pop();
                        }
                        let mut bind = |selector: Node<'_>| {
                            if selector.kind() == "namespace_wildcard" {
                                open_scopes.push(scope.clone());
                                return;
                            }
                            let alias = selector.child_by_field_name("alias");
                            if export && alias.is_some_and(|a| a.kind() == "wildcard") {
                                return;
                            }
                            let original = selector.child_by_field_name("name").unwrap_or(selector);
                            if !matches!(original.kind(), "identifier" | "operator_identifier") {
                                return;
                            }
                            let name = text(original);
                            let bound = text(alias.unwrap_or(original));
                            if bound == "scala" {
                                shadows.0.record("scala", root.byte_range());
                            }
                            path.push(name);
                            let builtin = builtin_scalar_path(&path);
                            path.pop();
                            match (alias, builtin) {
                                (None, Some((Anchor::Rooted, _))) => {}
                                (None, Some((Anchor::RelativeScala(head), _))) => {
                                    relative_imports.push((
                                        head,
                                        node.byte_range(),
                                        name,
                                        scope.clone(),
                                    ));
                                }
                                (Some(_), Some(_)) => {
                                    shadows.record_type(bound, scope.clone());
                                    shadows.record_type(name, scope.clone());
                                }
                                _ => shadows.record_type(bound, scope.clone()),
                            }
                        };
                        if last.kind() == "namespace_selectors" {
                            let mut cursor = last.walk();
                            for selector in last.named_children(&mut cursor) {
                                bind(selector);
                            }
                        } else {
                            bind(*last);
                        }
                    }
                    return Ok(WalkControl::SkipChildren);
                }
                _ => {}
            }
            Ok(WalkControl::Continue)
        })?;
        // Includes forward declarations. One conservative step covers even
        // transitive inheritance, without a name-only hierarchy resolver.
        if !member_names.is_empty() {
            for range in open_scopes {
                charge()?;
                for name in &member_names {
                    shadows.0.record(name, range.clone());
                }
            }
        }
        // Resolve relative imports after collecting forward-visible members.
        shadows.0.seal();
        relative_imports.retain(|(head, site, _, _)| shadows.0.covers(head, site.clone()));
        for (_, _, name, range) in relative_imports {
            shadows.record_type(name, range);
        }
        shadows.0.seal();
        Ok(shadows)
    }
}

fn scala_literal_node<'tree>(source: &str, mut node: Node<'tree>) -> Option<(Node<'tree>, bool)> {
    let mut negative = false;
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                node = first_named_child_matching(node, |_| true)?;
            }
            "prefix_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| source.get(operator.byte_range()) == Some("-"))
                    || has_direct_token(node, "-") =>
            {
                negative = !negative;
                node = first_named_child_matching(node, |_| true)?;
            }
            _ => return Some((node, negative)),
        }
    }
}

fn scala_decimal_integer(source: &str, node: Node<'_>) -> Option<(i128, bool)> {
    let (node, negative) = scala_literal_node(source, node)?;
    if node.kind() != "integer_literal" {
        return None;
    }
    let mut text = source.get(node.byte_range())?;
    let long = matches!(text.as_bytes().last(), Some(b'l' | b'L'));
    if long {
        text = &text[..text.len() - 1];
    }
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let magnitude = text.parse::<u128>().ok()?;
    let value = if negative {
        i128::try_from(magnitude)
            .ok()
            .or_else(|| (magnitude == (i128::MAX as u128) + 1).then_some(i128::MIN))?
            .checked_neg()
            .unwrap_or(i128::MIN)
    } else {
        i128::try_from(magnitude).ok()?
    };
    Some((value, long))
}

fn scala_boolean_literal(source: &str, node: Node<'_>) -> Option<bool> {
    let (node, negative) = scala_literal_node(source, node)?;
    if negative || node.kind() != "boolean_literal" {
        return None;
    }
    brokk_bifrost_core::analyzer::structural::adapter_helpers::boolean_literal_value(
        source.get(node.byte_range())?,
    )
}

/// The semantic value kind of a Scala decimal integer or Boolean literal.
/// Parentheses and unary minus are structural literal wrappers; every other
/// expression remains a generic constant so the caller cannot infer a type.
pub(crate) fn scala_scalar_literal_value_kind(
    source: &str,
    node: Node<'_>,
) -> Option<SemanticValueKind> {
    if let Some(value) = scala_boolean_literal(source, node) {
        return Some(SemanticValueKind::Boolean(value));
    }
    let (value, _) = scala_decimal_integer(source, node)?;
    if !(i64::MIN as i128..=i64::MAX as i128).contains(&value) {
        return None;
    }
    Some(if value < 0 {
        SemanticValueKind::SignedInteger(value)
    } else {
        SemanticValueKind::UnsignedInteger(value as u128)
    })
}

/// The scalar type of an integer or Boolean literal, using the shared Scala
/// literal classifier. Integer suffixes select `Long`; unsuffixed literals are
/// `Int`.
pub(crate) fn scala_scalar_type_for_literal(
    source: &str,
    node: Node<'_>,
) -> Option<DeclaredScalarType> {
    let name = scala_literal_type_name(source, node)?;
    match name {
        "Int" | "Long" | "Boolean" => scala_scalar_type_for_primitive_name(name),
        _ => None,
    }
}

/// A Scala declared primitive type supported by the scalar solver. The full
/// type path is required so aliases and user types never acquire primitive
/// operator semantics by name alone.
pub(crate) fn scala_scalar_type_for_type(
    shadows: &ScalaScalarShadows,
    source: &str,
    type_node: Node<'_>,
) -> Option<DeclaredScalarType> {
    if scala_deferred_parameter_type(type_node)
        || subtree_contains(type_node, scala_deferred_parameter_type)
        || type_node.parent().is_some_and(|parent| {
            parent.kind() == "parameter" && subtree_contains(parent, scala_deferred_parameter_type)
        })
    {
        return None;
    }
    // `Int @unchecked` and a parenthesized `(Int)` denote the wrapped type;
    // every other shape (singleton, projection, generic, function, ...) is not
    // a nominal scalar.
    let mut type_node = type_node;
    while matches!(type_node.kind(), "annotated_type" | "tuple_type") {
        let mut cursor = type_node.walk();
        let mut inner = type_node
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra() && child.kind() != "annotation");
        let (Some(only), None) = (inner.next(), inner.next()) else {
            return None;
        };
        type_node = only;
    }
    if !matches!(
        type_node.kind(),
        "type_identifier" | "stable_type_identifier"
    ) {
        return None;
    }
    let segments = scala_type_lookup_segments(type_node, source);
    let path = segments
        .iter()
        .map(|s| s.trim_matches('`'))
        .collect::<Vec<_>>();
    let (anchor, scalar) = builtin_scalar_path(&path)?;
    match anchor {
        Anchor::Bare(head) | Anchor::RelativeScala(head)
            if shadows.0.covers(head, type_node.byte_range()) =>
        {
            None
        }
        _ => Some(scalar),
    }
}

fn scala_scalar_type_for_primitive_name(name: &str) -> Option<DeclaredScalarType> {
    match name {
        "Int" => Some(DeclaredScalarType::Signed(32)),
        "Long" => Some(DeclaredScalarType::Signed(64)),
        "Short" => Some(DeclaredScalarType::Signed(16)),
        "Byte" => Some(DeclaredScalarType::Signed(8)),
        "Boolean" => Some(DeclaredScalarType::Boolean),
        _ => None,
    }
}

fn scala_deferred_parameter_type(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "by_name_type" | "lazy_parameter_type" | "repeated_parameter_type"
    )
}

/// The scalar type of a Scala `val` or `var`, using only its exact written
/// primitive type or a direct decimal integer/Boolean literal initializer.
pub(crate) fn scala_scalar_type_for_definition(
    shadows: &ScalaScalarShadows,
    source: &str,
    definition: Node<'_>,
) -> Option<DeclaredScalarType> {
    if !matches!(definition.kind(), "val_definition" | "var_definition")
        || subtree_contains(definition, |node| {
            matches!(node.kind(), "lazy_modifier" | "lazy") || has_direct_token(node, "lazy")
        })
    {
        return None;
    }
    if let Some(ty) = definition.child_by_field_name("type") {
        return scala_scalar_type_for_type(shadows, source, ty);
    }
    definition
        .child_by_field_name("value")
        .and_then(|value| scala_scalar_type_for_literal(source, value))
}

/// The declared scalar type of each Scala by-value parameter and local whose
/// type is exactly `Int`, `Long`, `Short`, `Byte`, or `Boolean`, or whose
/// initializer is a direct decimal integer or Boolean literal. By-name
/// parameters, lazy values, fields, aliases, and non-literal expressions have
/// no entry.
pub fn scala_declared_scalar_types(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
) -> Vec<(ValueId, DeclaredScalarType)> {
    declared_with_shadows(procedure, prepared, &ScalaScalarShadows::collect(prepared))
}
pub(super) fn declared_with_shadows(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
    shadows: &ScalaScalarShadows,
) -> Vec<(ValueId, DeclaredScalarType)> {
    let source = prepared.source();
    binding_nodes(procedure, prepared)
        .into_iter()
        .filter_map(|(value, parameter, node)| {
            let scalar_type = if parameter {
                (node.kind() == "parameter")
                    .then(|| node.child_by_field_name("type"))
                    .flatten()
                    .and_then(|type_node| scala_scalar_type_for_type(shadows, source, type_node))
            } else {
                (node.kind() == "identifier")
                    .then(|| node.parent())
                    .flatten()
                    .and_then(|definition| {
                        scala_scalar_type_for_definition(shadows, source, definition)
                    })
            }?;
            Some((value, scalar_type))
        })
        .collect()
}
