use crate::scala::supertypes::scala_type_lookup_segments;
use brokk_bifrost_core::analyzer::CodeUnit;
#[cfg(test)]
use brokk_bifrost_core::analyzer::ProjectFile;
pub use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::model::{CallableArity, ImportInfo};
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, first_named_child_matching, has_child_of_kind as has_direct_token,
    subtree_contains,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::Node;

/// The operator selected by an infix expression's AST field.
pub fn infix_operator<'source>(source: &'source str, node: Node<'_>) -> Option<&'source str> {
    node.child_by_field_name("operator")
        .map(|operator| node_text(operator, source))
}

/// The receiver and the argument of an infix application `left op right`,
/// which is the method call `left.op(right)`. SLS 6.12.3: an operator whose
/// last character is `:` is right-associative and is a member of its right
/// operand, so `h :: tail` is `tail.::(h)`.
pub fn infix_receiver_and_argument<'tree>(
    source: &str,
    node: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    if infix_operator(source, node)?.trim().ends_with(':') {
        Some((right, left))
    } else {
        Some((left, right))
    }
}
/// Source-ordered actuals of an infix call and whether argument adaptation is possible.
pub struct ScalaInfixArguments<'tree> {
    pub receiver: Node<'tree>,
    pub arguments: Vec<Node<'tree>>,
    pub adaptable: bool,
    pub named: bool,
}

pub fn is_infix_named_argument(node: Node<'_>) -> bool {
    node.kind() == "assignment_expression"
        && node
            .child_by_field_name("left")
            .is_some_and(|left| left.kind() == "identifier")
}

pub fn infix_arguments<'tree>(
    source: &str,
    node: Node<'tree>,
) -> Option<ScalaInfixArguments<'tree>> {
    let (receiver, operand) = infix_receiver_and_argument(source, node)?;
    if infix_operator(source, node)?.trim().ends_with(':') {
        return Some(ScalaInfixArguments {
            receiver,
            arguments: vec![operand],
            adaptable: false,
            named: false,
        });
    }
    let mut named = false;
    let (arguments, adaptable) = match operand.kind() {
        "tuple_expression" => {
            let mut cursor = operand.walk();
            let arguments: Vec<_> = operand
                .named_children(&mut cursor)
                .filter(|child| is_semantic_call_argument(*child))
                .collect();
            named = arguments
                .iter()
                .any(|child| is_infix_named_argument(*child));
            if named {
                (vec![operand], true)
            } else {
                let adaptable = arguments.len() >= 2;
                (arguments, adaptable)
            }
        }
        "parenthesized_expression" => {
            let mut cursor = operand.walk();
            (
                operand
                    .named_children(&mut cursor)
                    .filter(|child| is_semantic_call_argument(*child))
                    .collect(),
                false,
            )
        }
        "unit" => (Vec::new(), true),
        _ => (vec![operand], false),
    };
    Some(ScalaInfixArguments {
        receiver,
        arguments,
        adaptable,
        named,
    })
}
#[cfg(test)]
use tree_sitter::Parser;

/// The builtin type a Scala literal node denotes, using its selected value
/// where the spelling affects the type.
pub fn scala_literal_type_name(source: &str, mut node: Node<'_>) -> Option<&'static str> {
    loop {
        match node.kind() {
            "parenthesized_expression" => {
                node = first_named_child_matching(node, |_| true)?;
            }
            "prefix_expression"
                if node
                    .child_by_field_name("operator")
                    .and_then(|operator| source.get(operator.byte_range()))
                    == Some("-")
                    || has_direct_token(node, "-") =>
            {
                node = first_named_child_matching(node, |_| true)?;
            }
            _ => break,
        }
    }

    match node.kind() {
        "integer_literal" => {
            let text = source.get(node.byte_range())?;
            Some(
                if text
                    .as_bytes()
                    .last()
                    .is_some_and(|suffix| matches!(suffix, b'l' | b'L'))
                {
                    "Long"
                } else {
                    "Int"
                },
            )
        }
        "floating_point_literal" => {
            let text = source.get(node.byte_range())?;
            Some(
                if text
                    .as_bytes()
                    .last()
                    .is_some_and(|suffix| matches!(suffix, b'f' | b'F'))
                {
                    "Float"
                } else {
                    "Double"
                },
            )
        }
        "boolean_literal" | "true" | "false" => Some("Boolean"),
        "character_literal" => Some("Char"),
        "string" | "string_literal" | "interpolated_string_expression" => Some("String"),
        "unit" => Some("Unit"),
        _ => None,
    }
}

pub use brokk_bifrost_core::analyzer::scala_facts::{
    ScalaCallableParameterList, ScalaCallableRole, ScalaCallableSourceAlternative,
    ScalaDeclaredResult, ScalaGenericOwnerSourceFacts, ScalaParameterListKind,
    ScalaTypeExpressionPath,
};
use brokk_bifrost_core::analyzer::scala_facts::{
    ScalaDeclarationKind, ScalaDeclarationSourceFact, ScalaDeclarationVisibility,
};
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceFactRows};

/// A range-indexed consumer projection of canonical declaration properties.
#[derive(Clone, Default)]
pub struct ScalaSourceFacts {
    pub(crate) retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
    pub callable_alternatives_by_range: HashMap<(usize, usize), ScalaCallableSourceAlternative>,
    pub field_type_paths_by_range: HashMap<(usize, usize), Vec<String>>,
    pub type_alias_paths_by_range: HashMap<(usize, usize), Vec<String>>,
    pub stable_owner_ranges: HashSet<(usize, usize)>,
    pub enum_ranges: HashSet<(usize, usize)>,
    pub case_class_ranges: HashSet<(usize, usize)>,
    pub abstract_callable_ranges: HashSet<(usize, usize)>,
    pub generic_owner_facts_by_range: HashMap<(usize, usize), ScalaGenericOwnerSourceFacts>,
}

impl brokk_bifrost_core::retention_budget::SelfCharged for ScalaSourceFacts {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalaSourceFacts {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

impl ScalaSourceFacts {
    pub fn from_canonical(
        facts: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
        source: &SourceFactRows,
    ) -> Self {
        let mut projection = Self::default();
        for fact in &facts.declarations {
            let range = source
                .occurrence(source.declaration(fact.declaration).occurrence)
                .range;
            let key = (range.start_byte, range.end_byte);
            if let Some(callable) = &fact.callable {
                projection
                    .callable_alternatives_by_range
                    .insert(key, callable.clone());
            }
            if let Some(path) = &fact.field_type_path {
                projection
                    .field_type_paths_by_range
                    .insert(key, path.clone());
            }
            if let Some(path) = &fact.type_alias_path {
                projection
                    .type_alias_paths_by_range
                    .insert(key, path.clone());
            }
            if fact.stable_owner {
                projection.stable_owner_ranges.insert(key);
            }
            if fact.is_enum {
                projection.enum_ranges.insert(key);
            }
            if fact.is_case_class {
                projection.case_class_ranges.insert(key);
            }
            if fact.is_abstract_callable {
                projection.abstract_callable_ranges.insert(key);
            }
            if let Some(owner) = &fact.generic_owner {
                projection
                    .generic_owner_facts_by_range
                    .insert(key, owner.clone());
            }
        }
        projection
    }

    /// Estimate the heap retained by this projection for the owning byte-bounded
    /// memo. The estimate includes container capacities and nested strings and
    /// paths that are not covered by `size_of::<Self>()`.
    pub fn estimated_retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::{allocation_size, hash_table_heap_bytes};
        fn vec_heap<T>(values: &Vec<T>) -> usize {
            allocation_size(values.capacity().saturating_mul(std::mem::size_of::<T>()))
        }
        fn strings(values: &Vec<String>) -> usize {
            vec_heap(values)
                + values
                    .iter()
                    .map(|s| allocation_size(s.capacity()))
                    .sum::<usize>()
        }
        fn expression(value: &ScalaTypeExpressionPath) -> usize {
            strings(&value.segments)
                + vec_heap(&value.arguments)
                + value.arguments.iter().map(expression).sum::<usize>()
        }
        fn lists<T>(values: &Vec<Vec<T>>, inner: impl Fn(&T) -> usize) -> usize {
            vec_heap(values)
                + values
                    .iter()
                    .map(|list| vec_heap(list) + list.iter().map(&inner).sum::<usize>())
                    .sum::<usize>()
        }
        let mut bytes = std::mem::size_of::<Self>();
        bytes += hash_table_heap_bytes(
            self.callable_alternatives_by_range.capacity(),
            std::mem::size_of::<((usize, usize), ScalaCallableSourceAlternative)>(),
        );
        for value in self.callable_alternatives_by_range.values() {
            bytes += vec_heap(&value.shape);
            bytes += lists(&value.parameter_defaults, |_| 0);
            bytes += lists(&value.parameter_function_arities, |_| 0);
            bytes += lists(&value.parameter_type_paths, |path| {
                path.as_ref().map_or(0, strings)
            });
            bytes += lists(&value.parameter_type_expressions, |path| {
                path.as_ref().map_or(0, expression)
            });
            bytes += lists(&value.parameter_function_type_paths, |paths| {
                paths.as_ref().map_or(0, |paths| {
                    vec_heap(paths)
                        + paths
                            .iter()
                            .map(|path| path.as_ref().map_or(0, strings))
                            .sum::<usize>()
                })
            });
            bytes += value
                .extension_receiver_type_path
                .as_ref()
                .map_or(0, strings);
            bytes += value.return_type_path.as_ref().map_or(0, strings);
            bytes += value.return_type_expression.as_ref().map_or(0, expression);
        }
        for map in [
            &self.field_type_paths_by_range,
            &self.type_alias_paths_by_range,
        ] {
            bytes += hash_table_heap_bytes(
                map.capacity(),
                std::mem::size_of::<((usize, usize), Vec<String>)>(),
            );
            bytes += map.values().map(strings).sum::<usize>();
        }
        for ranges in [
            &self.stable_owner_ranges,
            &self.enum_ranges,
            &self.case_class_ranges,
            &self.abstract_callable_ranges,
        ] {
            bytes +=
                hash_table_heap_bytes(ranges.capacity(), std::mem::size_of::<(usize, usize)>());
        }
        bytes += hash_table_heap_bytes(
            self.generic_owner_facts_by_range.capacity(),
            std::mem::size_of::<((usize, usize), ScalaGenericOwnerSourceFacts)>(),
        );
        for value in self.generic_owner_facts_by_range.values() {
            bytes += strings(&value.type_parameters)
                + vec_heap(&value.supertypes)
                + value.supertypes.iter().map(expression).sum::<usize>();
        }
        bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScalaMethodValueContext {
    Unknown,
    Function(ScalaFunctionParameterShape),
    Incompatible,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ScalaParameterTypeIdentity {
    Builtin(&'static str),
    Declaration(CodeUnit),
    Logical(String),
    LogicalCandidates(Vec<String>),
    TypeParameter(String),
    Unresolved(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScalaFunctionParameterShape {
    pub arity: usize,
    pub parameter_types: Option<Vec<ScalaParameterTypeIdentity>>,
    pub parameter_types_authoritative: bool,
}

impl ScalaFunctionParameterShape {
    pub fn arity_only(arity: usize) -> Self {
        Self {
            arity,
            parameter_types: None,
            parameter_types_authoritative: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallArgumentListKind {
    Ordinary,
    Contextual,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalaCallArgumentList {
    pub arity: usize,
    pub kind: ScalaCallArgumentListKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalaCallSiteShape {
    pub lists: Vec<ScalaCallArgumentList>,
    /// Builtin types of the first ordinary argument list's literal arguments,
    /// positionally aligned (`None` per argument when it is not a literal, and
    /// `None` overall when the list is unknown or uses named arguments).
    /// Purely kind-derived, so numeric literal suffixes are not represented;
    /// consumers must treat numeric/numeric differences as inconclusive
    /// (see `scala_numeric_builtins`).
    pub leading_literal_argument_types: Option<Vec<Option<&'static str>>>,
    pub method_value_arity: Option<usize>,
    pub method_value_parameter_types: Option<Vec<ScalaParameterTypeIdentity>>,
    pub method_value_parameter_types_authoritative: bool,
    pub type_arguments_only: bool,
}

impl ScalaCallSiteShape {
    pub fn ordinary(arities: &[usize]) -> Self {
        Self {
            lists: arities
                .iter()
                .copied()
                .map(|arity| ScalaCallArgumentList {
                    arity,
                    kind: ScalaCallArgumentListKind::Ordinary,
                })
                .collect(),
            leading_literal_argument_types: None,
            method_value_arity: None,
            method_value_parameter_types: None,
            method_value_parameter_types_authoritative: false,
            type_arguments_only: false,
        }
    }

    /// The shape of a *method value*: the callable is named but no argument
    /// list is written, so Scala eta-expands it and the expected function type
    /// -- when it is knowable -- states the arity instead of a written list.
    pub fn method_value(shape: Option<ScalaFunctionParameterShape>) -> Self {
        Self {
            lists: Vec::new(),
            leading_literal_argument_types: None,
            method_value_arity: shape.as_ref().map(|shape| shape.arity),
            method_value_parameter_types_authoritative: shape
                .as_ref()
                .is_some_and(|shape| shape.parameter_types_authoritative),
            method_value_parameter_types: shape.and_then(|shape| shape.parameter_types),
            type_arguments_only: false,
        }
    }

    pub fn with_method_value_arity(mut self, arity: Option<usize>) -> Self {
        self.method_value_arity = arity;
        self.method_value_parameter_types = None;
        self.method_value_parameter_types_authoritative = false;
        self
    }

    pub fn with_method_value_shape(mut self, shape: Option<ScalaFunctionParameterShape>) -> Self {
        self.method_value_arity = shape.as_ref().map(|shape| shape.arity);
        self.method_value_parameter_types_authoritative = shape
            .as_ref()
            .is_some_and(|shape| shape.parameter_types_authoritative);
        self.method_value_parameter_types = shape.and_then(|shape| shape.parameter_types);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallableUsePolicy {
    OrdinaryMethod,
    CompleteCall,
}

/// The callable namespace selected by Scala syntax before overload shapes are
/// considered.
///
/// A source-backed constructor `CodeUnit` may carry the primary constructor
/// and one or more `def this` alternatives.  Conversely, a class and its
/// companion `apply` share a source-visible name.  Keeping the site role
/// separate from call shape prevents either family from making an unrelated
/// alternative look unique merely because its arity happens to fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallableSiteRole {
    Ordinary,
    ExplicitConstruction,
    PrimaryConstruction,
}

impl ScalaCallableSiteRole {
    pub fn accepts(self, declared: ScalaCallableRole) -> bool {
        match self {
            Self::Ordinary => declared == ScalaCallableRole::Ordinary,
            Self::ExplicitConstruction => matches!(
                declared,
                ScalaCallableRole::PrimaryConstructor | ScalaCallableRole::SecondaryConstructor
            ),
            Self::PrimaryConstruction => declared == ScalaCallableRole::PrimaryConstructor,
        }
    }

    pub fn use_policy(self) -> ScalaCallableUsePolicy {
        match self {
            Self::Ordinary => ScalaCallableUsePolicy::OrdinaryMethod,
            Self::ExplicitConstruction | Self::PrimaryConstruction => {
                ScalaCallableUsePolicy::CompleteCall
            }
        }
    }
}

/// Why a Scala declaration's parameter lists cannot accept a call site's
/// ordered argument-list sequence (#1478 M3).
///
/// Each variant is produced at the exact branch of
/// [`scala_call_shape_relation`] that refused, so the reason a row publishes is
/// the reason the resolver's own filter acted on. This enum is the language's
/// own vocabulary; the analysis side maps it to the language-neutral
/// `CallableRejectionReason`, which this crate does not depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallShapeMismatch {
    /// One argument list supplies fewer arguments than the corresponding
    /// declared list requires.
    ListArityBelow,
    /// One argument list supplies more arguments than the corresponding
    /// declared list accepts.
    ListArityAbove,
    /// The site supplies more argument lists than the declaration and its
    /// declared result can consume, or an ordinary list met a declared list
    /// that only a contextual argument list can fill.
    ListShape,
    /// Only type arguments were written, but the declaration still requires an
    /// explicit value list.
    TypeArgumentsOnly,
    /// Every declared list matched but more than one explicit list is still
    /// unfilled, which no single further application can complete.
    UnfillableRemainder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallShapeRelation {
    Incompatible(ScalaCallShapeMismatch),
    Complete,
    Partial { next_explicit_arity: CallableArity },
}

#[cfg(test)]
fn scala_source_facts(source: &str) -> Option<ScalaSourceFacts> {
    let mut parser = Parser::new();
    parser
        .set_language(&crate::scala::language::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(source, None)?;
    let file = brokk_bifrost_core::analyzer::ProjectFile::new(std::env::temp_dir(), "source.scala");
    let parsed = crate::scala::declarations::parse_scala_file(&file, source, &tree);
    let source = parsed.source_facts.as_ref()?;
    Some(ScalaSourceFacts::from_canonical(
        source.scala.as_ref()?,
        &source.occurrences,
    ))
}

/// A direct access modifier on a class belongs to its primary constructor.
pub(crate) fn scala_primary_constructor_modifier(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| child.kind() == "access_modifier")
}

pub(crate) fn scala_access_qualifier(node: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.kind() == "access_qualifier" {
            return node.named_child(0);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor).filter(|child| {
            matches!(
                child.kind(),
                "modifiers" | "access_modifier" | "access_qualifier"
            ) && !(matches!(node.kind(), "class_definition" | "full_enum_case")
                && child.kind() == "access_modifier")
        }));
    }
    None
}

pub(crate) fn scala_declaration_modifiers(
    node: Node<'_>,
) -> (ScalaDeclarationVisibility, bool, bool, bool) {
    let mut visibility = ScalaDeclarationVisibility::Public;
    let mut is_explicitly_abstract = false;
    let mut is_sealed = false;
    let mut is_final = false;
    let mut modifiers = vec![node];
    while let Some(current) = modifiers.pop() {
        let mut cursor = current.walk();
        for child in current.children(&mut cursor) {
            match child.kind() {
                "access_modifier"
                    if matches!(current.kind(), "class_definition" | "full_enum_case") => {}
                "modifiers" | "access_modifier" => modifiers.push(child),
                "private" => visibility = ScalaDeclarationVisibility::NonApi,
                "protected" if visibility != ScalaDeclarationVisibility::NonApi => {
                    visibility = ScalaDeclarationVisibility::Protected;
                }
                "abstract" => is_explicitly_abstract = true,
                "sealed" => is_sealed = true,
                "final" => is_final = true,
                _ => {}
            }
        }
    }
    (visibility, is_explicitly_abstract, is_sealed, is_final)
}

pub(crate) fn scala_declaration_source_fact(
    node: Node<'_>,
    source: &str,
    declaration: SourceDeclarationId,
) -> ScalaDeclarationSourceFact {
    let kind = match node.kind() {
        "class_definition" => ScalaDeclarationKind::Class,
        "trait_definition" => ScalaDeclarationKind::Trait,
        "object_definition" => ScalaDeclarationKind::Object,
        "enum_definition" => ScalaDeclarationKind::Enum,
        "full_enum_case" | "simple_enum_case" => ScalaDeclarationKind::EnumCase,
        "type_definition" => ScalaDeclarationKind::TypeAlias,
        _ => ScalaDeclarationKind::Other,
    };
    let (visibility, is_explicitly_abstract, is_sealed, is_final) =
        scala_declaration_modifiers(node);
    let mut fact = ScalaDeclarationSourceFact {
        declaration,
        kind,
        visibility,
        access_boundary: None,
        is_explicitly_abstract,
        is_sealed,
        is_final,
        callable: None,
        field_type_path: None,
        type_alias_path: None,
        stable_owner: false,
        is_enum: false,
        is_case_class: false,
        is_full_enum_case: node.kind() == "full_enum_case",
        is_abstract_callable: false,
        is_term_field: matches!(
            node.kind(),
            "val_definition"
                | "var_definition"
                | "val_declaration"
                | "var_declaration"
                | "class_parameter"
                | "simple_enum_case"
        ),
        generic_owner: None,
        lexical_prefixes: Vec::new(),
        lexical_scopes: Vec::new(),
    };
    match node.kind() {
        "val_definition" | "var_definition" | "val_declaration" | "var_declaration"
        | "class_parameter" => {
            if let Some(path) = node
                .child_by_field_name("type")
                .map(|type_node| scala_type_lookup_segments(type_node, source))
                .filter(|segments| !segments.is_empty())
            {
                fact.field_type_path = Some(path);
            }
        }
        "type_definition" => {
            if let Some(path) = node
                .child_by_field_name("type")
                .map(|type_node| scala_alias_underlying_type_path(type_node, source))
                .filter(|segments| !segments.is_empty())
            {
                fact.type_alias_path = Some(path);
            }
        }
        "function_definition" | "function_declaration" => {
            if node.kind() == "function_declaration" {
                fact.is_abstract_callable = true;
            }
            let mut cursor = node.walk();
            let parameter_lists = node
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "parameters")
                .collect::<Vec<_>>();
            let shape = parameter_lists
                .iter()
                .copied()
                .map(callable_parameter_list)
                .collect();
            let parameter_function_arities = parameter_lists
                .iter()
                .copied()
                .map(parameter_function_arities)
                .collect();
            let parameter_defaults = parameter_lists
                .iter()
                .copied()
                .map(callable_parameter_defaults)
                .collect();
            let parameter_type_paths = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_type_paths(parameters, source))
                .collect();
            let parameter_type_expressions = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_type_expressions(parameters, source))
                .collect();
            let parameter_function_type_paths = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_function_type_paths(parameters, source))
                .collect();
            fact.callable = Some(ScalaCallableSourceAlternative {
                role: node
                    .child_by_field_name("name")
                    .filter(|name| node_text(*name, source).trim() == "this")
                    .map_or(ScalaCallableRole::Ordinary, |_| {
                        ScalaCallableRole::SecondaryConstructor
                    }),
                shape,
                result: declared_result(node.child_by_field_name("return_type"), source),
                parameter_defaults,
                parameter_function_arities,
                parameter_type_paths,
                parameter_type_expressions,
                parameter_function_type_paths,
                extension_receiver_type_path: enclosing_extension_receiver_type_path(node, source),
                return_type_path: node
                    .child_by_field_name("return_type")
                    .map(|return_type| scala_type_lookup_segments(return_type, source))
                    .filter(|segments| !segments.is_empty()),
                return_type_is_singleton: node
                    .child_by_field_name("return_type")
                    .is_some_and(super::namespace::scala_type_reference_is_singleton),
                return_type_expression: node
                    .child_by_field_name("return_type")
                    .and_then(|return_type| scala_type_expression_path(return_type, source)),
            });
            fact.generic_owner = Some(scala_generic_owner_facts(node, source));
        }
        "class_definition" | "full_enum_case" => {
            let mut cursor = node.walk();
            let parameter_lists = node
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "class_parameters")
                .collect::<Vec<_>>();
            let mut lists = parameter_lists
                .iter()
                .copied()
                .map(callable_parameter_list)
                .collect::<Vec<_>>();
            let mut parameter_defaults = parameter_lists
                .iter()
                .copied()
                .map(callable_parameter_defaults)
                .collect::<Vec<_>>();
            let parameter_function_arities = parameter_lists
                .iter()
                .copied()
                .map(parameter_function_arities)
                .collect::<Vec<_>>();
            let parameter_type_paths = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_type_paths(parameters, source))
                .collect::<Vec<_>>();
            let parameter_type_expressions = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_type_expressions(parameters, source))
                .collect::<Vec<_>>();
            let parameter_function_type_paths = parameter_lists
                .iter()
                .copied()
                .map(|parameters| parameter_function_type_paths(parameters, source))
                .collect::<Vec<_>>();
            if lists.is_empty() {
                lists.push(ScalaCallableParameterList::explicit(CallableArity::exact(
                    0,
                )));
                parameter_defaults.push(Vec::new());
            }
            fact.callable = Some(ScalaCallableSourceAlternative {
                role: ScalaCallableRole::PrimaryConstructor,
                shape: lists,
                // A constructor's result is the class being defined,
                // and construction syntax consumes exactly the class's
                // parameter lists.
                result: ScalaDeclaredResult::UNDECLARED,
                parameter_defaults,
                parameter_function_arities,
                parameter_type_paths,
                parameter_type_expressions,
                parameter_function_type_paths,
                extension_receiver_type_path: None,
                return_type_path: None,
                return_type_is_singleton: false,
                return_type_expression: None,
            });
            let is_case_class = if node.kind() == "full_enum_case" {
                true
            } else {
                let mut children = node.walk();
                node.children(&mut children)
                    .any(|child| child.kind() == "case")
            };
            if is_case_class {
                fact.is_case_class = true;
            }
            fact.generic_owner = Some(scala_generic_owner_facts(node, source));
        }
        "object_definition" | "enum_definition" => {
            fact.stable_owner = true;
            if node.kind() == "enum_definition" {
                fact.is_enum = true;
            }
            fact.generic_owner = Some(scala_generic_owner_facts(node, source));
        }
        "trait_definition" => {
            fact.generic_owner = Some(scala_generic_owner_facts(node, source));
        }
        _ => {}
    }
    fact
}

fn scala_alias_underlying_type_path(type_node: Node<'_>, source: &str) -> Vec<String> {
    if type_node.kind() != "compound_type" {
        return scala_type_lookup_segments(type_node, source);
    }

    let mut cursor = type_node.walk();
    let mut candidates = type_node
        .named_children(&mut cursor)
        .filter(|child| !matches!(child.kind(), "refinement" | "structural_type"))
        .map(|child| scala_type_lookup_segments(child, source))
        .filter(|path| !path.is_empty())
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    if candidates.len() == 1 {
        candidates.pop().expect("one compound alias base")
    } else {
        Vec::new()
    }
}

/// The type parameters `node` writes, in declaration order.
///
/// The grammar spells an invariant parameter directly in the multi-valued
/// `name` field of `type_parameters` and a variant one as its own child, so
/// both arms are named children of the list and one filtered walk covers them.
/// A bound (`upper_bound`, `context_bound`, ...) and an `annotation` are named
/// children of the same list and are not parameters, which is why the filter
/// is a positive kind list rather than a count of children.
///
/// A nested `type_parameters` (the `[_]` of a higher-kinded `F[_]`) belongs to
/// the parameter that already counted, so it is deliberately not one of the
/// kinds.
pub fn scala_declared_type_parameter_names(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = node.child_by_field_name("type_parameters").or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "type_parameters")
    }) else {
        return Vec::new();
    };
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| {
            matches!(
                parameter.kind(),
                "contravariant_type_parameter"
                    | "covariant_type_parameter"
                    | "identifier"
                    | "operator_identifier"
                    | "type_lambda"
                    | "wildcard"
            )
        })
        .filter_map(|parameter| {
            let name = parameter
                .child_by_field_name("name")
                .or_else(|| {
                    let mut cursor = parameter.walk();
                    parameter.named_children(&mut cursor).find(|child| {
                        matches!(child.kind(), "type_identifier" | "operator_identifier")
                    })
                })
                .or_else(|| {
                    let mut cursor = parameter.walk();
                    parameter
                        .named_children(&mut cursor)
                        .find(|child| child.kind() == "identifier")
                })
                .unwrap_or(parameter);
            matches!(
                name.kind(),
                "identifier" | "operator_identifier" | "type_identifier"
            )
            .then(|| node_text(name, source).trim().to_string())
            .filter(|name| !name.is_empty())
        })
        .collect()
}

fn scala_generic_owner_facts(node: Node<'_>, source: &str) -> ScalaGenericOwnerSourceFacts {
    let type_parameters = scala_declared_type_parameter_names(node, source);
    let supertypes = crate::scala::supertypes::scala_supertype_lookup_nodes(node)
        .into_iter()
        .filter_map(|(parent, _)| scala_type_expression_path(parent, source))
        .collect::<Vec<_>>();
    ScalaGenericOwnerSourceFacts {
        type_parameters,
        supertypes,
    }
}

fn scala_type_expression_path(node: Node<'_>, source: &str) -> Option<ScalaTypeExpressionPath> {
    enum Work<'tree> {
        Visit(Node<'tree>),
        Assemble(Vec<String>, usize),
    }
    let mut work = vec![Work::Visit(node)];
    let mut values = Vec::<ScalaTypeExpressionPath>::new();
    while let Some(next) = work.pop() {
        let node = match next {
            Work::Assemble(segments, count) => {
                assert!(values.len() >= count);
                let arguments = values.split_off(values.len() - count);
                values.push(ScalaTypeExpressionPath {
                    segments,
                    arguments,
                });
                continue;
            }
            Work::Visit(node) => node,
        };
        let mut cursor = node.walk();
        let (segments, arguments) = match node.kind() {
            "repeated_parameter_type" | "by_name_type" | "lazy_parameter_type" => {
                work.push(Work::Visit(node.named_children(&mut cursor).next()?));
                continue;
            }
            "annotated_type" => {
                work.push(Work::Visit(
                    node.named_children(&mut cursor)
                        .find(|child| child.kind() != "annotation")?,
                ));
                continue;
            }
            "function_type" => {
                let parameters = node.child_by_field_name("parameter_types")?;
                let mut arguments = parameters.named_children(&mut cursor).collect::<Vec<_>>();
                let segments = vec![format!("scala.Function{}", arguments.len())];
                arguments.push(node.child_by_field_name("return_type")?);
                (segments, arguments)
            }
            "tuple_type" => {
                let arguments = node.named_children(&mut cursor).collect::<Vec<_>>();
                (vec![format!("scala.Tuple{}", arguments.len())], arguments)
            }
            "infix_type" => {
                let operator = node_text(node.child_by_field_name("operator")?, source).trim();
                if operator.is_empty() {
                    return None;
                }
                (
                    vec![operator.to_string()],
                    vec![
                        node.child_by_field_name("left")?,
                        node.child_by_field_name("right")?,
                    ],
                )
            }
            "wildcard_type" | "wildcard" => (vec!["_".to_string()], Vec::new()),
            "generic_type" | "applied_constructor_type" => {
                let children = node.named_children(&mut cursor).collect::<Vec<_>>();
                let arguments = children
                    .iter()
                    .find(|child| child.kind() == "type_arguments")
                    .map(|arguments| arguments.named_children(&mut cursor).collect())
                    .unwrap_or_default();
                let constructor = children.into_iter().find(|child| {
                    !matches!(
                        child.kind(),
                        "type_arguments" | "arguments" | "annotation" | "structural_type"
                    )
                })?;
                (scala_type_lookup_segments(constructor, source), arguments)
            }
            "identifier"
            | "operator_identifier"
            | "type_identifier"
            | "stable_type_identifier"
            | "projected_type"
            | "singleton_type" => (scala_type_lookup_segments(node, source), Vec::new()),
            _ => return None,
        };
        if segments.is_empty() {
            return None;
        }
        work.push(Work::Assemble(segments, arguments.len()));
        work.extend(arguments.into_iter().rev().map(Work::Visit));
    }
    assert_eq!(values.len(), 1);
    values.pop()
}

/// Return only the value binders introduced by a `val`/`var` definition.
///
/// A definition whose whole pattern is one simple identifier is a value
/// definition, so `val Utility = other.Utility` binds `Utility` whatever its
/// capitalization. Anything else is a real pattern -- `val Some(value) = opt`
/// -- and follows the pattern rule below.
pub fn scala_definition_binder_names<'a>(node: Node<'_>, source: &'a str) -> Vec<&'a str> {
    if matches!(node.kind(), "identifier" | "operator_identifier") {
        return nonempty_node_text(node, source).into_iter().collect();
    }
    scala_pattern_binder_names(node, source)
}

fn nonempty_node_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let text = node_text(node, source).trim();
    (!text.is_empty()).then_some(text)
}

/// Return only the value binders introduced by a Scala pattern.
///
/// Pattern syntax mixes declaration positions with type paths, extractor
/// owners, infix operators, and named-pattern labels.  A generic identifier
/// walk therefore cannot define lexical scope correctly.  This parser-backed
/// collector follows the grammar's pattern fields and deliberately excludes
/// every non-binding role.
pub fn scala_pattern_binder_names<'a>(node: Node<'_>, source: &'a str) -> Vec<&'a str> {
    scala_pattern_binder_nodes(node, source)
        .into_iter()
        .filter_map(|node| nonempty_node_text(node, source))
        .collect()
}

fn scala_pattern_binder_nodes<'tree>(node: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    let mut binders = Vec::new();
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" | "operator_identifier" => {
                if is_scala_variable_pattern_name(node, source) {
                    binders.push(node);
                }
            }
            "typed_pattern" | "repeat_pattern" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    stack.push(pattern);
                }
            }
            "case_class_pattern" => {
                let mut cursor = node.walk();
                let mut patterns = node
                    .children_by_field_name("pattern", &mut cursor)
                    .collect::<Vec<_>>();
                patterns.reverse();
                stack.extend(patterns);
            }
            "capture_pattern" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    stack.push(pattern);
                }
                if let Some(name) = node.child_by_field_name("name") {
                    stack.push(name);
                }
            }
            "infix_pattern" => {
                if let Some(right) = node.child_by_field_name("right") {
                    stack.push(right);
                }
                if let Some(left) = node.child_by_field_name("left") {
                    stack.push(left);
                }
            }
            // Scala 3 named extractor arguments use `label = pattern`; the
            // leading identifier names the extractor field and is not a new
            // local.  The grammar does not expose fields for this node, so skip
            // its first named child and recurse into the value pattern only.
            "named_pattern" => {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor).skip(1).collect::<Vec<_>>();
                children.reverse();
                stack.extend(children);
            }
            "stable_identifier"
            | "stable_type_identifier"
            | "type_identifier"
            | "given_pattern"
            | "literal"
            | "wildcard" => {}
            _ => {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor).collect::<Vec<_>>();
                children.reverse();
                stack.extend(children);
            }
        }
    }
    binders
}

/// Whether a simple identifier in pattern position introduces a new local
/// rather than naming an existing stable value.
///
/// This is Scala's own rule (SLS 8.1.1): a variable pattern is a simple
/// identifier that starts with a lower case letter, and every other simple
/// identifier -- `case Origin =>`, a backquoted `` case `limit` => `` -- is a
/// stable identifier pattern that *matches against* what the name denotes.
/// Reading `Origin` as a binder made a case-object pattern shadow the object it
/// names, so the site recorded no reference at all (#2078).
pub fn is_scala_variable_pattern_name(node: Node<'_>, source: &str) -> bool {
    let name = node_text(node, source).trim();
    node.grammar_name() != "_backquoted_id"
        && name
            .chars()
            .next()
            .is_none_or(|first| !first.is_uppercase())
}

/// Whether this exact identifier node declares a case-pattern value binder.
/// Comparing node identities matters when a binder intentionally has the same
/// spelling as a qualifier in its own type annotation.
pub fn is_scala_case_pattern_binder(node: Node<'_>, source: &str) -> bool {
    is_scala_case_pattern_binder_with_parents(node, source, &ParentIndex::unindexed())
}

pub fn is_scala_case_pattern_binder_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> bool {
    if !matches!(node.kind(), "identifier" | "operator_identifier") {
        return false;
    }
    let mut current = parents.parent(node);
    while let Some(parent) = current {
        if parent.kind() == "case_clause" {
            return parent
                .child_by_field_name("pattern")
                .filter(|pattern| {
                    pattern.start_byte() <= node.start_byte()
                        && node.end_byte() <= pattern.end_byte()
                })
                .is_some_and(|pattern| {
                    scala_pattern_binder_nodes(pattern, source)
                        .into_iter()
                        .any(|binder| binder.id() == node.id())
                });
        }
        current = parents.parent(parent);
    }
    false
}

/// Return the parser-derived lookup paths of every direct alternative in a
/// Scala 3 union type. Tree-sitter represents `A | B` as an `infix_type`; only
/// the `|` operator is flattened, so unrelated infix/compound type syntax is
/// never reinterpreted as a union.
pub fn scala_union_type_alternative_paths(
    node: Node<'_>,
    source: &str,
) -> Option<Vec<Vec<String>>> {
    if !is_union_type(node, source) {
        return None;
    }

    let mut alternatives = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if is_union_type(current, source) {
            stack.push(current.child_by_field_name("right")?);
            stack.push(current.child_by_field_name("left")?);
            continue;
        }
        let path = scala_type_lookup_segments(current, source);
        if path.is_empty() {
            return None;
        }
        alternatives.push(path);
    }
    (!alternatives.is_empty()).then_some(alternatives)
}

fn is_union_type(node: Node<'_>, source: &str) -> bool {
    node.kind() == "infix_type"
        && node
            .child_by_field_name("operator")
            .is_some_and(|operator| node_text(operator, source).trim() == "|")
}

fn enclosing_extension_receiver_type_path(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    let (_, type_node) = enclosing_extension_receiver(node)?;
    Some(scala_type_lookup_segments(type_node, source)).filter(|segments| !segments.is_empty())
}

/// The `extension_definition` that directly encloses callable `node`, and the
/// type node of its receiver parameter.
fn enclosing_extension_receiver(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == "extension_definition" {
            let parameters = ancestor.child_by_field_name("parameters")?;
            let mut cursor = parameters.walk();
            return parameters
                .named_children(&mut cursor)
                .find(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
                .and_then(|parameter| parameter.child_by_field_name("type"))
                .map(|type_node| (ancestor, type_node));
        }
        if matches!(
            ancestor.kind(),
            "function_definition" | "function_declaration"
        ) {
            return None;
        }
        current = ancestor.parent();
    }
    None
}

/// The receiver a Scala 3 `extension` clause gives the callables it encloses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScalaExtensionReceiver {
    /// The clause's own type parameters. They are in scope in the receiver
    /// and in the signature of every callable the clause encloses.
    pub type_parameters: Vec<String>,
    /// The parsed receiver type, absent when the type has a form that
    /// `ScalaTypeExpressionPath` does not represent.
    pub receiver_type: Option<ScalaTypeExpressionPath>,
}

/// The extension receiver of callable `node`, or `None` when no `extension`
/// clause directly encloses it.
pub fn scala_extension_receiver(node: Node<'_>, source: &str) -> Option<ScalaExtensionReceiver> {
    let (extension, type_node) = enclosing_extension_receiver(node)?;
    Some(ScalaExtensionReceiver {
        type_parameters: scala_declared_type_parameter_names(extension, source),
        receiver_type: scala_type_expression_path(type_node, source),
    })
}

pub(crate) fn callable_arity_for_parameters(parameters: Node<'_>) -> CallableArity {
    let mut total = 0usize;
    let mut required = 0usize;
    let mut repeated = false;
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if !matches!(parameter.kind(), "parameter" | "class_parameter") {
            continue;
        }
        total += 1;
        let is_repeated = parameter
            .child_by_field_name("type")
            .is_some_and(contains_repeated_parameter_type);
        repeated |= is_repeated;
        if parameter.child_by_field_name("default_value").is_none() && !is_repeated {
            required += 1;
        }
    }
    CallableArity::new(required, total, repeated)
}

fn callable_parameter_list(parameters: Node<'_>) -> ScalaCallableParameterList {
    let mut cursor = parameters.walk();
    let kind = if parameters
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "using" | "implicit"))
    {
        ScalaParameterListKind::Contextual
    } else {
        ScalaParameterListKind::Explicit
    };
    ScalaCallableParameterList {
        arity: callable_arity_for_parameters(parameters),
        kind,
    }
}

fn callable_parameter_defaults(parameters: Node<'_>) -> Vec<bool> {
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
        .map(|parameter| parameter.child_by_field_name("default_value").is_some())
        .collect()
}

fn parameter_function_arities(parameters: Node<'_>) -> Vec<Option<usize>> {
    parameter_type_nodes(parameters)
        .into_iter()
        .map(|type_node| type_node.and_then(function_type_arity))
        .collect()
}

fn parameter_type_paths(parameters: Node<'_>, source: &str) -> Vec<Option<Vec<String>>> {
    parameter_type_nodes(parameters)
        .into_iter()
        .map(|type_node| type_node.and_then(|type_node| named_type_path(type_node, source)))
        .collect()
}

fn parameter_type_expressions(
    parameters: Node<'_>,
    source: &str,
) -> Vec<Option<ScalaTypeExpressionPath>> {
    parameter_type_nodes(parameters)
        .into_iter()
        .map(|type_node| {
            type_node.and_then(|type_node| scala_type_expression_path(type_node, source))
        })
        .collect()
}

fn parameter_function_type_paths(
    parameters: Node<'_>,
    source: &str,
) -> Vec<Option<Vec<Option<Vec<String>>>>> {
    parameter_type_nodes(parameters)
        .into_iter()
        .map(|type_node| {
            type_node.and_then(|type_node| function_parameter_type_paths(type_node, source))
        })
        .collect()
}

fn parameter_type_nodes<'tree>(parameters: Node<'tree>) -> Vec<Option<Node<'tree>>> {
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
        .map(|parameter| parameter.child_by_field_name("type"))
        .collect()
}

fn function_parameter_type_paths(
    type_node: Node<'_>,
    source: &str,
) -> Option<Vec<Option<Vec<String>>>> {
    if type_node.kind() != "function_type" {
        return None;
    }
    let parameter_types = type_node.child_by_field_name("parameter_types")?;
    let mut cursor = parameter_types.walk();
    Some(
        parameter_types
            .named_children(&mut cursor)
            .map(|parameter_type| named_type_path(parameter_type, source))
            .collect(),
    )
}

/// Preserve only parser-proven named type paths. Applied, function, union, and
/// other compound types need richer structural comparison; treating only
/// their leading constructor as exact would make same-arity overloads unsafe.
fn named_type_path(type_node: Node<'_>, source: &str) -> Option<Vec<String>> {
    if !matches!(
        type_node.kind(),
        "type_identifier" | "stable_type_identifier" | "projected_type"
    ) {
        return None;
    }
    let path = scala_type_lookup_segments(type_node, source);
    (!path.is_empty()).then_some(path)
}

fn function_type_arity(type_node: Node<'_>) -> Option<usize> {
    if type_node.kind() != "function_type" {
        return None;
    }
    let parameter_types = type_node.child_by_field_name("parameter_types")?;
    let mut cursor = parameter_types.walk();
    Some(parameter_types.named_children(&mut cursor).count())
}

pub(crate) fn contains_repeated_parameter_type(node: Node<'_>) -> bool {
    subtree_contains(node, |current| current.kind() == "repeated_parameter_type")
}

/// Scala value types that no application list can consume. Every other named
/// type stays applicable: it can alias a function type, and `Seq`, `Map`,
/// `String` and friends carry an `apply` member of their own. Each name is the
/// simple spelling of a `scala` package type.
pub const NON_APPLICABLE_RESULT_TYPES: [&str; 9] = [
    "Unit", "Boolean", "Byte", "Short", "Int", "Long", "Float", "Double", "Char",
];

/// Read from the declaration how many application lists its result can consume
/// beyond the declared parameter lists (#1853).
fn declared_result(return_type: Option<Node<'_>>, source: &str) -> ScalaDeclaredResult {
    // An inferred result rules nothing out.
    let Some(return_type) = return_type else {
        return ScalaDeclaredResult::OPEN;
    };
    let mut result = return_type;
    let mut function_lists = 0usize;
    while result.kind() == "function_type" {
        let Some(next) = result.child_by_field_name("return_type") else {
            break;
        };
        function_lists += 1;
        result = next;
    }
    ScalaDeclaredResult {
        function_lists,
        open: result.kind() != "type_identifier"
            || !NON_APPLICABLE_RESULT_TYPES.contains(&node_text(result, source).trim()),
    }
}

pub fn scala_import_path(info: &ImportInfo) -> Option<String> {
    crate::scala::wildcard_imports::scala_import_path(info)
}

pub struct ScalaImportContextIndex {
    segments: Vec<ScalaImportContextSegment>,
}

fn advance_context_cursor<T>(
    segments: &[T],
    byte: usize,
    cursor: &mut usize,
    start_byte: impl Fn(&T) -> usize,
) {
    while *cursor + 1 < segments.len() && start_byte(&segments[*cursor + 1]) <= byte {
        *cursor += 1;
    }
}

pub struct ScalaPackageContextIndex {
    segments: Vec<ScalaPackageContextSegment>,
}

struct ScalaPackageContextSegment {
    start_byte: usize,
    prefixes: Vec<String>,
    package_segments: Vec<String>,
    package_locations: Vec<(usize, usize)>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalaPackageContextIndex {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::vec_slot_bytes(&self.segments)
            + self
                .segments
                .iter()
                .map(|segment| {
                    segment.prefixes.retained_bytes()
                        + segment.package_segments.retained_bytes()
                        + brokk_bifrost_core::hash::vec_slot_bytes(&segment.package_locations)
                })
                .sum::<usize>()
    }
}

impl ScalaPackageContextIndex {
    pub fn new(root: Node<'_>, source: &str) -> Self {
        let mut boundaries = vec![0, root.end_byte()];
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            // A `package object p` body is a package scope of its own (#2082),
            // exactly like a `package p` clause body, so it starts and ends a
            // segment here too.
            if matches!(node.kind(), "package_clause" | "package_object") {
                boundaries.push(node.start_byte());
                boundaries.push(node.end_byte());
                if let Some(body) = node.child_by_field_name("body") {
                    boundaries.push(body.start_byte());
                    boundaries.push(body.end_byte());
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        boundaries.sort_unstable();
        boundaries.dedup();

        let mut segments = Vec::<ScalaPackageContextSegment>::new();
        for start_byte in boundaries {
            let (prefixes, package_segments, package_locations) =
                crate::scala::wildcard_imports::scala_package_context_at(root, source, start_byte);
            if let Some(last) = segments.last()
                && last.prefixes == prefixes
                && last.package_segments == package_segments
                && last.package_locations == package_locations
            {
                continue;
            }
            segments.push(ScalaPackageContextSegment {
                start_byte,
                prefixes,
                package_segments,
                package_locations,
            });
        }
        if segments.is_empty() {
            segments.push(ScalaPackageContextSegment {
                start_byte: 0,
                prefixes: Vec::new(),
                package_segments: Vec::new(),
                package_locations: Vec::new(),
            });
        }
        Self { segments }
    }

    pub(crate) fn package_segments_at(&self, byte: usize) -> &[String] {
        let index = self
            .segments
            .partition_point(|segment| segment.start_byte <= byte)
            .saturating_sub(1);
        &self.segments[index].package_segments
    }

    pub(crate) fn package_boundary_at(&self, byte: usize, package: &str) -> Option<(usize, usize)> {
        let index = self
            .segments
            .partition_point(|segment| segment.start_byte <= byte)
            .saturating_sub(1);
        let segment = &self.segments[index];
        let locations = &segment.package_locations;
        let mut path = String::new();
        let mut selected = None;
        for (part, &location) in segment.package_segments.iter().zip(locations) {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(part);
            if path == package {
                selected = Some(location);
            }
        }
        selected
    }

    pub fn advance_to(&self, byte: usize, cursor: &mut usize) -> &[String] {
        advance_context_cursor(&self.segments, byte, cursor, |segment| segment.start_byte);
        &self.segments[*cursor].prefixes
    }

    pub fn prefixes_at(&self, byte: usize) -> &[String] {
        let index = self
            .segments
            .partition_point(|segment| segment.start_byte <= byte)
            .saturating_sub(1);
        &self.segments[index].prefixes
    }
}

pub fn scala_import_is_visible_at_byte(import: &ImportInfo, byte: usize) -> bool {
    let Some(path) = import.path.as_ref() else {
        return true;
    };
    let end_byte = path
        .lexical_scopes
        .last()
        .map(|scope| scope.end_byte)
        .unwrap_or(usize::MAX);
    path.declaration_start_byte <= byte && byte < end_byte
}

struct ScalaImportContextSegment {
    start_byte: usize,
    import_indices: Vec<usize>,
}

impl ScalaImportContextIndex {
    pub fn new(imports: &[ImportInfo], file_end_byte: usize) -> Self {
        let mut events = Vec::with_capacity(imports.len() * 2);
        for (index, import) in imports.iter().enumerate() {
            let Some(path) = import.path.as_ref() else {
                events.push((0, true, index));
                events.push((file_end_byte, false, index));
                continue;
            };
            let end_byte = path
                .lexical_scopes
                .last()
                .map(|scope| scope.end_byte)
                .unwrap_or(file_end_byte);
            if path.declaration_start_byte < end_byte {
                events.push((path.declaration_start_byte, true, index));
                events.push((end_byte, false, index));
            }
        }
        events.sort_by_key(|(byte, enters, index)| (*byte, *enters, *index));

        let mut active = vec![false; imports.len()];
        let mut segments = vec![ScalaImportContextSegment {
            start_byte: 0,
            import_indices: Vec::new(),
        }];
        let mut cursor = 0;
        while cursor < events.len() {
            let byte = events[cursor].0;
            while cursor < events.len() && events[cursor].0 == byte {
                let (_, enters, index) = events[cursor];
                active[index] = enters;
                cursor += 1;
            }
            let import_indices = active
                .iter()
                .enumerate()
                .filter_map(|(index, active)| active.then_some(index))
                .collect();
            if let Some(last) = segments.last_mut().filter(|last| last.start_byte == byte) {
                last.import_indices = import_indices;
            } else {
                segments.push(ScalaImportContextSegment {
                    start_byte: byte,
                    import_indices,
                });
            }
        }
        Self { segments }
    }

    pub fn advance_to(&self, byte: usize, cursor: &mut usize) -> &[usize] {
        advance_context_cursor(&self.segments, byte, cursor, |segment| segment.start_byte);
        &self.segments[*cursor].import_indices
    }
}

pub fn is_identifier_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "identifier" | "type_identifier" | "operator_identifier"
    )
}

pub fn is_bare_companion_method_value_reference(node: Node<'_>) -> bool {
    if node.kind() != "identifier" || is_call_function_reference(node) {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "arguments" => true,
        "val_definition" | "var_definition" => parent.child_by_field_name("value") == Some(node),
        _ => false,
    }
}

/// Where a Scala *method value* stands, and the arity the site itself states.
pub struct ScalaMethodValueSite<'tree> {
    /// The outermost expression occupying the value position: the reference
    /// with its member qualifier, type arguments, and `_` wrapper.
    pub expression: Node<'tree>,
    /// The parameter count of the function type the site writes, when the site
    /// writes one. An argument's expected type belongs to the callee instead,
    /// so it is `None` here and the caller resolves it.
    pub written_arity: Option<usize>,
}

/// The method-value site this reference occupies, or `None` when it occupies
/// none.
///
/// A reference that writes no argument list still denotes the callable it
/// names: Scala eta-expands `m`, `m[T]` and `m _` where a function value is
/// expected. Two positions state that expectation structurally -- an argument
/// of a call, whose parameter type the callee declares, and a `val`/`var`/`def`
/// that writes a `function_type`. A definition that writes some other type
/// expects a plain value, so a reference in it is a read, not an
/// eta-expansion.
///
/// A reference that *is* applied occupies no method-value site: its enclosing
/// `call_expression` stands in those positions, not the reference, so the
/// written argument lists remain the site's shape.
pub fn scala_method_value_site(node: Node<'_>) -> Option<ScalaMethodValueSite<'_>> {
    scala_method_value_site_with_parents(node, &ParentIndex::unindexed())
}

pub fn scala_method_value_site_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Option<ScalaMethodValueSite<'tree>> {
    let mut expression = field_expression_for_member_with_parents(node, parents).unwrap_or(node);
    while let Some(generic) = parents.parent(expression).filter(|generic| {
        generic.kind() == "generic_function"
            && generic.child_by_field_name("function") == Some(expression)
    }) {
        expression = generic;
    }
    // `m _` is one `method_value` node around the reference (SLS 6.7).
    if let Some(method_value) = parents
        .parent(expression)
        .filter(|parent| parent.kind() == "method_value")
    {
        expression = method_value;
    }
    let parent = parents.parent(expression)?;
    let written_type = match parent.kind() {
        "arguments" => {
            return is_semantic_call_argument(expression).then_some(ScalaMethodValueSite {
                expression,
                written_arity: None,
            });
        }
        "val_definition" | "var_definition"
            if parent.child_by_field_name("value") == Some(expression) =>
        {
            parent.child_by_field_name("type")?
        }
        "function_definition" if parent.child_by_field_name("body") == Some(expression) => {
            parent.child_by_field_name("return_type")?
        }
        _ => return None,
    };
    if written_type.kind() != "function_type" {
        return None;
    }
    let parameter_types = written_type.child_by_field_name("parameter_types")?;
    let mut cursor = parameter_types.walk();
    Some(ScalaMethodValueSite {
        expression,
        written_arity: Some(parameter_types.named_children(&mut cursor).count()),
    })
}

/// In `A TypeOperator B`, the grammar exposes `TypeOperator` as the exact
/// `operator` field of `infix_type`, even when it is an ordinary `identifier`.
pub fn is_infix_type_operator_reference(node: Node<'_>) -> bool {
    is_infix_type_operator_reference_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_scala_object_reference(node: Node<'_>) -> bool {
    is_singleton_type_reference_with_parents(node, &ParentIndex::unindexed())
        || is_stable_type_qualifier(node)
        || qualified_stable_type_expression_shape_role(node).is_some_and(|role| {
            matches!(
                role,
                ScalaQualifiedStableTypeRole::Apply | ScalaQualifiedStableTypeRole::Extractor
            )
        })
        || is_extractor_reference(node)
        || is_infix_pattern_operator(node)
        || is_field_expression_value(node)
        || is_bare_term_reference(node)
}

fn qualified_stable_type_expression_shape_role(
    node: Node<'_>,
) -> Option<ScalaQualifiedStableTypeRole> {
    let parents = ParentIndex::unindexed();
    let (_, expression) = stable_type_expression_with_parents(node, &parents)?;
    Some(qualified_stable_type_role(expression, &parents))
}

fn stable_type_expression_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut stable = parents
        .parent(node)
        .filter(|parent| parent.kind() == "stable_type_identifier")?;
    let mut cursor = stable.walk();
    if stable.named_children(&mut cursor).last() != Some(node) {
        return None;
    }
    while let Some(parent) = parents
        .parent(stable)
        .filter(|parent| parent.kind() == "stable_type_identifier")
    {
        let mut cursor = parent.walk();
        if parent.named_children(&mut cursor).last() != Some(stable) {
            break;
        }
        stable = parent;
    }
    Some((stable, widen_type_expression(stable, parents)))
}

fn widen_type_expression<'tree>(
    mut expression: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Node<'tree> {
    while let Some(parent) = parents.parent(expression).filter(|parent| {
        matches!(
            parent.kind(),
            "generic_type" | "applied_constructor_type" | "annotated_type" | "type"
        )
    }) {
        expression = parent;
    }
    expression
}

fn qualified_stable_type_role(
    expression: Node<'_>,
    parents: &ParentIndex<'_>,
) -> ScalaQualifiedStableTypeRole {
    parents
        .parent(expression)
        .map(|parent| {
            if parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(expression)
            {
                ScalaQualifiedStableTypeRole::Apply
            } else if parent.kind() == "case_class_pattern"
                && parent.child_by_field_name("type") == Some(expression)
            {
                ScalaQualifiedStableTypeRole::Extractor
            } else if parent.kind() == "instance_expression" {
                ScalaQualifiedStableTypeRole::Constructor
            } else {
                ScalaQualifiedStableTypeRole::Type
            }
        })
        .unwrap_or(ScalaQualifiedStableTypeRole::Type)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScalaQualifiedStableTypeRole {
    Type,
    Apply,
    Extractor,
    Constructor,
}

pub struct ScalaQualifiedStableTypeReference<'tree> {
    pub segments: Vec<String>,
    pub expression: Node<'tree>,
    pub role: ScalaQualifiedStableTypeRole,
}

pub fn qualified_stable_type_reference<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<ScalaQualifiedStableTypeReference<'tree>> {
    qualified_stable_type_reference_with_parents(node, source, &ParentIndex::unindexed())
}

pub fn qualified_stable_type_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> Option<ScalaQualifiedStableTypeReference<'tree>> {
    let (expression, role, segments) = if let Some((expression, role, segments)) =
        qualified_stable_type_expression_role(node, source, parents)
    {
        (expression, role, segments)
    } else {
        qualified_stable_term_application(node, source, parents)?
    };
    if segments.len() <= 1 {
        return None;
    }

    Some(ScalaQualifiedStableTypeReference {
        segments,
        expression,
        role,
    })
}

fn qualified_stable_term_application<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> Option<(Node<'tree>, ScalaQualifiedStableTypeRole, Vec<String>)> {
    let mut expression = parents.parent(node)?;
    if expression.kind() != "field_expression"
        || expression.child_by_field_name("field") != Some(node)
    {
        return None;
    }

    let mut fields = Vec::new();
    let mut path = expression;
    while path.kind() == "field_expression" {
        fields.push(path.child_by_field_name("field")?);
        path = path.child_by_field_name("value")?;
    }
    if !matches!(path.kind(), "identifier" | "type_identifier") {
        return None;
    }
    fields.push(path);
    fields.reverse();
    let segments = fields
        .into_iter()
        .map(|segment| node_text(segment, source).trim().to_string())
        .collect::<Vec<_>>();
    if segments.iter().any(String::is_empty) {
        return None;
    }

    if parents.parent(expression).is_some_and(|parent| {
        parent.kind() == "generic_function"
            && parent.child_by_field_name("function") == Some(expression)
    }) {
        expression = parents.parent(expression)?;
    }
    let call = parents.parent(expression)?;
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(expression)
    {
        return None;
    }
    Some((expression, ScalaQualifiedStableTypeRole::Apply, segments))
}

fn qualified_stable_type_expression_role<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> Option<(Node<'tree>, ScalaQualifiedStableTypeRole, Vec<String>)> {
    let (expression, segments) =
        if let Some((stable, expression)) = stable_type_expression_with_parents(node, parents) {
            (expression, scala_type_lookup_segments(stable, source))
        } else {
            let stable = parents
                .parent(node)
                .filter(|parent| parent.kind() == "stable_identifier")?;
            let reference = stable_identifier_reference_with_parents(node, source, parents)?;
            (widen_type_expression(stable, parents), reference.segments)
        };
    Some((
        expression,
        qualified_stable_type_role(expression, parents),
        segments,
    ))
}

pub fn is_scala_class_reference(node: Node<'_>, source: &str) -> bool {
    is_scala_class_reference_with_parents(node, source, &ParentIndex::unindexed())
}

pub fn is_scala_class_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> bool {
    is_type_like_reference_with_parents(node, source, parents)
        && !is_singleton_type_reference_with_parents(node, parents)
        && !is_stable_type_qualifier_with_parents(node, parents)
        && !is_extractor_reference_with_parents(node, parents)
        && !is_infix_pattern_operator_with_parents(node, parents)
        && !parents.parent(node).is_some_and(|parent| {
            parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node)
        })
}

fn is_type_like_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> bool {
    node.kind() == "type_identifier"
        || is_constructor_like_reference_with_parents(node, source, parents)
        || is_anonymous_instance_mixin_type_reference_with_parents(node, source, parents)
        || is_infix_type_operator_reference_with_parents(node, parents)
        || parent_kind_with_parents(node, parents).is_some_and(|kind| {
            matches!(
                kind,
                "type" | "generic_type" | "parameterized_type" | "extends_clause"
            )
        })
}

/// Tree-sitter parses Scala 2-style anonymous mixins such as
/// `new Base with First with Mixin` as a left-associated `infix_expression`
/// chain. Only the right-hand operands of a `with` chain rooted at an
/// `instance_expression` are type roles; an ordinary term infix expression is
/// not.
fn is_anonymous_instance_mixin_type_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> bool {
    let mut operand = node;
    while let Some(parent) = parents.parent(operand).filter(|parent| {
        matches!(
            parent.kind(),
            "generic_type" | "applied_constructor_type" | "annotated_type" | "type"
        ) && (parent.child_by_field_name("type") == Some(operand)
            || parent.named_child(0) == Some(operand))
    }) {
        operand = parent;
    }

    let Some(expression) = parents.parent(operand).filter(|parent| {
        parent.kind() == "infix_expression"
            && parent.child_by_field_name("right") == Some(operand)
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| node_text(operator, source).trim() == "with")
    }) else {
        return false;
    };

    let Some(mut left) = expression.child_by_field_name("left") else {
        return false;
    };
    loop {
        let mut constructed = left;
        while constructed.kind() == "call_expression" {
            let Some(function) = constructed.child_by_field_name("function") else {
                return false;
            };
            constructed = function;
        }
        if constructed.kind() == "instance_expression" {
            return true;
        }
        let Some(previous) = left.child_by_field_name("left").filter(|_| {
            left.kind() == "infix_expression"
                && left
                    .child_by_field_name("operator")
                    .is_some_and(|operator| node_text(operator, source).trim() == "with")
        }) else {
            return false;
        };
        left = previous;
    }
}

pub fn is_infix_type_operator_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    parents.parent(node).is_some_and(|parent| {
        parent.kind() == "infix_type" && parent.child_by_field_name("operator") == Some(node)
    })
}

pub fn is_constructor_like_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> bool {
    let prefix = source[..node.start_byte()].trim_end();
    prefix.ends_with("new")
        || parent_kind_with_parents(node, parents)
            .is_some_and(|kind| matches!(kind, "call_expression" | "type"))
}

fn parent_kind_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Option<&'static str> {
    parents.parent(node).map(|parent| parent.kind())
}

fn is_singleton_type_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    parents
        .parent(node)
        .is_some_and(|parent| parent.kind() == "singleton_type")
}

pub fn is_stable_type_qualifier(node: Node<'_>) -> bool {
    is_stable_type_qualifier_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_stable_type_qualifier_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    let Some(parent) = parents
        .parent(node)
        .filter(|parent| parent.kind() == "stable_type_identifier")
    else {
        return false;
    };
    let mut cursor = parent.walk();
    parent.named_children(&mut cursor).last() != Some(node)
}

pub fn is_extractor_reference(node: Node<'_>) -> bool {
    is_extractor_reference_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_extractor_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    let Some(parent) = parents.parent(node) else {
        return false;
    };
    if parent.kind() == "case_class_pattern" {
        return parent
            .named_child(0)
            .is_some_and(|constructor| constructor == node);
    }
    if parent.kind() != "call_expression" || parent.child_by_field_name("function") != Some(node) {
        return false;
    }
    let mut current = Some(parent);
    while let Some(ancestor) = current {
        if ancestor.kind() == "case_clause" {
            return ancestor
                .child_by_field_name("pattern")
                .is_some_and(|pattern| {
                    pattern.start_byte() <= node.start_byte()
                        && node.end_byte() <= pattern.end_byte()
                });
        }
        current = parents.parent(ancestor);
    }
    false
}

pub fn is_infix_pattern_operator(node: Node<'_>) -> bool {
    is_infix_pattern_operator_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_infix_pattern_operator_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    parents.parent(node).is_some_and(|parent| {
        parent.kind() == "infix_pattern" && parent.child_by_field_name("operator") == Some(node)
    })
}

pub fn is_call_function_reference(node: Node<'_>) -> bool {
    is_call_function_reference_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_call_function_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    let mut expression = node;
    if let Some(generic) = parents.parent(expression).filter(|parent| {
        parent.kind() == "generic_function"
            && parent.child_by_field_name("function") == Some(expression)
    }) {
        expression = generic;
    }
    parents.parent(expression).is_some_and(|parent| {
        parent.kind() == "call_expression"
            && parent.child_by_field_name("function") == Some(expression)
    })
}

/// Peel the type-argument wrapper from a call's parser-recorded function.
///
/// Scala `Factory[A](...)` is a `call_expression` whose function is a
/// `generic_function`, while `Factory(...)` exposes the identifier directly.
/// Call-role consumers must classify both through the same reference node so
/// generic applications retain the identifier's exact source range.
pub fn invocation_function_reference(function: Node<'_>) -> Node<'_> {
    if function.kind() == "generic_function" {
        function.child_by_field_name("function").unwrap_or(function)
    } else {
        function
    }
}

pub fn is_terminal_stable_field_reference(node: Node<'_>) -> bool {
    let Some(field) = node.parent().filter(|parent| {
        parent.kind() == "field_expression" && parent.child_by_field_name("field") == Some(node)
    }) else {
        return false;
    };
    !field.parent().is_some_and(|parent| {
        parent.kind() == "call_expression" && parent.child_by_field_name("function") == Some(field)
    })
}

/// Resolve a stable object path from its tree-sitter structure. The root and
/// each child segment are resolved independently so callers never infer object
/// identity by splitting source text.
pub fn resolve_stable_object_expression<T>(
    mut node: Node<'_>,
    source: &str,
    mut resolve_root: impl FnMut(&str) -> Option<T>,
    mut resolve_child: impl FnMut(&T, &str) -> Option<T>,
) -> Option<T> {
    let mut fields = Vec::new();
    while node.kind() == "field_expression" {
        fields.push(node.child_by_field_name("field")?);
        node = node.child_by_field_name("value")?;
    }
    if !matches!(node.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let root = node_text(node, source).trim();
    if root.is_empty() {
        return None;
    }
    let mut resolved = resolve_root(root)?;
    for field in fields.into_iter().rev() {
        let field = node_text(field, source).trim();
        if field.is_empty() {
            return None;
        }
        resolved = resolve_child(&resolved, field)?;
    }
    Some(resolved)
}

/// The ordered identifier segments of the dotted expression `node` spells.
///
/// `pkg.sub.Owner` and `Owner.Nested` both reach here as nested
/// `field_expression` nodes, and the walk reads the parser's `value`/`field`
/// structure rather than splitting the source spelling. A path whose root is
/// not a plain identifier -- a call result, a literal, a `new` -- has no stable
/// segments and yields `None`.
pub fn stable_path_segments(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    let segments = resolve_stable_object_expression(
        node,
        source,
        |root| Some(vec![root.to_string()]),
        |segments, member| {
            let mut extended = segments.clone();
            extended.push(member.to_string());
            Some(extended)
        },
    )?;
    (segments.len() >= 2).then_some(segments)
}

pub struct ScalaStableIdentifierReference {
    pub segments: Vec<String>,
}

/// Return the ordered identifier leaves of the outermost `stable_identifier`
/// containing `node`, but only when `node` is that path's terminal leaf. Scala
/// represents these paths recursively, so walking named children preserves the
/// grammar's structure without reparsing the source spelling.
pub fn stable_identifier_reference<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<ScalaStableIdentifierReference> {
    stable_identifier_reference_with_parents(node, source, &ParentIndex::unindexed())
}

pub fn stable_identifier_reference_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> Option<ScalaStableIdentifierReference> {
    let mut expression = parents
        .parent(node)
        .filter(|parent| parent.kind() == "stable_identifier")?;
    while let Some(parent) = parents
        .parent(expression)
        .filter(|parent| parent.kind() == "stable_identifier")
    {
        expression = parent;
    }

    let leaves = stable_identifier_leaf_nodes(expression)?;
    if leaves.last().copied() != Some(node) {
        return None;
    }
    stable_identifier_reference_from_leaves(leaves, source)
}

fn stable_identifier_leaf_nodes<'tree>(expression: Node<'tree>) -> Option<Vec<Node<'tree>>> {
    let mut leaves = Vec::new();
    let mut stack = vec![expression];
    while let Some(current) = stack.pop() {
        if matches!(current.kind(), "identifier" | "operator_identifier") {
            leaves.push(current);
            continue;
        }
        if current.kind() != "stable_identifier" {
            return None;
        }
        for index in (0..current.named_child_count()).rev() {
            stack.push(current.named_child(index)?);
        }
    }
    Some(leaves)
}

fn stable_identifier_reference_from_leaves<'tree>(
    leaves: Vec<Node<'tree>>,
    source: &str,
) -> Option<ScalaStableIdentifierReference> {
    let segments = leaves
        .into_iter()
        .map(|leaf| node_text(leaf, source).trim().to_string())
        .collect::<Vec<_>>();
    if segments.len() < 2 || segments.iter().any(String::is_empty) {
        return None;
    }
    Some(ScalaStableIdentifierReference { segments })
}

/// Return the shortest parser-backed stable path ending at `node`. Unlike
/// `stable_identifier_reference`, this preserves intermediate selections in a
/// nested chain so a file-major walk can emit every field edge exactly once.
pub fn stable_identifier_prefix_reference<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<ScalaStableIdentifierReference> {
    let mut expression = node
        .parent()
        .filter(|parent| parent.kind() == "stable_identifier")?;
    loop {
        let leaves = stable_identifier_leaf_nodes(expression)?;
        if leaves.last().copied() == Some(node)
            && let Some(reference) = stable_identifier_reference_from_leaves(leaves, source)
        {
            return Some(reference);
        }
        expression = expression
            .parent()
            .filter(|parent| parent.kind() == "stable_identifier")?;
    }
}

/// Return the parser-backed stable type path ending at an intermediate
/// qualifier. For example, visiting `ReferenceOr` in
/// `OpenAPI.ReferenceOr.Or[Int]` yields `[OpenAPI, ReferenceOr]`.
pub fn stable_type_prefix_reference<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<ScalaStableIdentifierReference> {
    let mut stable = node
        .parent()
        .filter(|parent| parent.kind() == "stable_type_identifier")?;
    while let Some(parent) = stable
        .parent()
        .filter(|parent| parent.kind() == "stable_type_identifier")
    {
        let mut cursor = parent.walk();
        if parent.named_children(&mut cursor).last() != Some(stable) {
            break;
        }
        stable = parent;
    }

    let mut leaves = Vec::new();
    let mut stack = vec![stable];
    while let Some(current) = stack.pop() {
        if matches!(current.kind(), "identifier" | "type_identifier") {
            leaves.push(current);
            continue;
        }
        if current.kind() != "stable_type_identifier" {
            return None;
        }
        for index in (0..current.named_child_count()).rev() {
            stack.push(current.named_child(index)?);
        }
    }
    let node_index = leaves.iter().position(|leaf| *leaf == node)?;
    if node_index == 0 || node_index + 1 >= leaves.len() {
        return None;
    }
    let segments = leaves[..=node_index]
        .iter()
        .map(|leaf| node_text(*leaf, source).trim().to_string())
        .collect::<Vec<_>>();
    if segments.iter().any(String::is_empty) {
        return None;
    }
    Some(ScalaStableIdentifierReference { segments })
}

/// Return the parser-backed stable field path whose terminal leaf is an
/// intermediate qualifier of a longer selection. For example, visiting `Sink`
/// in `scaladsl.Sink.foreachAsync` yields `[scaladsl, Sink]`. Requiring the
/// enclosing field expression to be the value of another field expression
/// keeps ordinary terminal selections under their existing receiver/member
/// dispatch.
pub fn intermediate_field_qualifier_reference<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<ScalaStableIdentifierReference> {
    let expression = node.parent().filter(|parent| {
        parent.kind() == "field_expression" && parent.child_by_field_name("field") == Some(node)
    })?;
    if !expression.parent().is_some_and(|parent| {
        parent.kind() == "field_expression"
            && parent.child_by_field_name("value") == Some(expression)
    }) {
        return None;
    }

    let mut fields = Vec::new();
    let mut path = expression;
    while path.kind() == "field_expression" {
        fields.push(path.child_by_field_name("field")?);
        path = path.child_by_field_name("value")?;
    }
    if !matches!(path.kind(), "identifier" | "type_identifier") {
        return None;
    }
    fields.push(path);
    fields.reverse();
    let segments = fields
        .into_iter()
        .map(|segment| node_text(segment, source).trim().to_string())
        .collect::<Vec<_>>();
    (segments.len() >= 2 && segments.iter().all(|segment| !segment.is_empty()))
        .then_some(ScalaStableIdentifierReference { segments })
}

fn is_bare_term_reference(node: Node<'_>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "class_definition"
        | "object_definition"
        | "trait_definition"
        | "enum_definition"
        | "function_declaration"
        | "type_parameters"
        | "import_declaration"
        | "stable_type_identifier"
        | "singleton_type"
        | "case_class_pattern"
        | "infix_pattern" => false,
        "parameter" | "class_parameter" => {
            parent.child_by_field_name("default_value") == Some(node)
        }
        "function_definition" => parent.child_by_field_name("body") == Some(node),
        "val_definition" | "var_definition" => parent.child_by_field_name("pattern") != Some(node),
        "field_expression" => parent.child_by_field_name("field") != Some(node),
        _ => true,
    }
}

pub fn is_field_expression_value(node: Node<'_>) -> bool {
    is_field_expression_value_with_parents(node, &ParentIndex::unindexed())
}

fn is_field_expression_value_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    parents.parent(node).is_some_and(|parent| {
        parent.kind() == "field_expression" && parent.child_by_field_name("value") == Some(node)
    })
}

pub fn is_qualified_stable_root(node: Node<'_>) -> bool {
    is_qualified_stable_root_with_parents(node, &ParentIndex::unindexed())
}

pub fn is_qualified_stable_root_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> bool {
    if is_field_expression_value_with_parents(node, parents) {
        return true;
    }
    let Some(mut path) = parents.parent(node).filter(|parent| {
        matches!(
            parent.kind(),
            "stable_identifier" | "stable_type_identifier"
        )
    }) else {
        return false;
    };
    loop {
        let Some(first) = path.named_child(0) else {
            return false;
        };
        if matches!(
            first.kind(),
            "identifier" | "operator_identifier" | "type_identifier"
        ) {
            return first == node;
        }
        if !matches!(first.kind(), "stable_identifier" | "stable_type_identifier") {
            return false;
        }
        path = first;
    }
}

pub fn is_constructor_like_reference(node: Node<'_>, source: &str) -> bool {
    is_constructor_like_reference_with_parents(node, source, &ParentIndex::unindexed())
}

pub use brokk_bifrost_core::analyzer::tree_walk::has_ancestor_kind;

pub fn field_expression_for_member(node: Node<'_>) -> Option<Node<'_>> {
    field_expression_for_member_with_parents(node, &ParentIndex::unindexed())
}

pub fn field_expression_for_member_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Option<Node<'tree>> {
    let parent = parents.parent(node)?;
    if parent.kind() == "field_expression" && parent.child_by_field_name("field") == Some(node) {
        Some(parent)
    } else {
        None
    }
}

pub fn is_owner_qualified_this(qualifier: Node<'_>, source: &str) -> bool {
    qualifier.kind() == "field_expression"
        && qualifier
            .child_by_field_name("field")
            .is_some_and(|field| node_text(field, source).trim() == "this")
}

pub fn stable_type_qualifier(node: Node<'_>, source: &str) -> Option<String> {
    stable_type_qualifier_with_parents(node, source, &ParentIndex::unindexed())
}

pub fn stable_type_qualifier_with_parents<'tree>(
    node: Node<'tree>,
    source: &str,
    parents: &ParentIndex<'tree>,
) -> Option<String> {
    let parent = parents.parent(node)?;
    if parent.kind() != "stable_type_identifier" || parent.end_byte() != node.end_byte() {
        return None;
    }
    let prefix = source[parent.start_byte()..node.start_byte()]
        .trim()
        .trim_end_matches('.')
        .trim_end_matches('$')
        .to_string();
    (!prefix.is_empty()).then_some(prefix)
}

pub fn call_arities_for_reference(node: Node<'_>, source: &str) -> Option<Vec<usize>> {
    call_arities_for_reference_with_parents(node, &ParentIndex::unindexed(), source)
}

pub fn call_arities_for_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
    source: &str,
) -> Option<Vec<usize>> {
    call_site_shape_for_reference_with_parents(node, parents, source)
        .map(|shape| shape.lists.into_iter().map(|list| list.arity).collect())
}

pub fn call_site_shape_for_reference(node: Node<'_>, source: &str) -> Option<ScalaCallSiteShape> {
    call_site_shape_for_reference_with_parents(node, &ParentIndex::unindexed(), source)
}

pub fn call_site_shape_for_reference_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
    source: &str,
) -> Option<ScalaCallSiteShape> {
    // Qualified extractor types may wrap the focused terminal in stable and
    // applied type nodes before reaching the case-class pattern.
    let mut pattern_type = node;
    while let Some(parent) = parents.parent(pattern_type).filter(|parent| {
        if parent.kind() == "stable_type_identifier" {
            let mut cursor = parent.walk();
            return parent.named_children(&mut cursor).last() == Some(pattern_type);
        }
        matches!(
            parent.kind(),
            "generic_type" | "applied_constructor_type" | "annotated_type" | "type"
        )
    }) {
        pattern_type = parent;
    }
    if let Some(parent) = parents.parent(pattern_type).filter(|parent| {
        parent.kind() == "case_class_pattern"
            && parent.child_by_field_name("type") == Some(pattern_type)
    }) {
        // In Scala 3 indented cases tree-sitter exposes the constructor type
        // through the same `pattern` field as the arguments. Counting named
        // children other than the parser-proven type is stable in both forms.
        let mut cursor = parent.walk();
        let arity = parent
            .named_children(&mut cursor)
            .filter(|child| *child != pattern_type)
            .count();
        return Some(ScalaCallSiteShape::ordinary(&[arity]));
    }
    let parent = parents.parent(node)?;
    if parent.kind() == "infix_pattern" && parent.child_by_field_name("operator") == Some(node) {
        return Some(ScalaCallSiteShape::ordinary(&[1]));
    }
    if parent.kind() == "infix_expression" && parent.child_by_field_name("operator") == Some(node) {
        return Some(ScalaCallSiteShape {
            lists: vec![ScalaCallArgumentList {
                arity: 1,
                kind: ScalaCallArgumentListKind::Ordinary,
            }],
            leading_literal_argument_types: None,
            method_value_arity: None,
            method_value_parameter_types: None,
            method_value_parameter_types_authoritative: false,
            type_arguments_only: false,
        });
    }
    let mut expression = field_expression_for_member_with_parents(node, parents).unwrap_or(node);
    let mut leading_literal_argument_types = None;
    let mut type_arguments_only = false;
    while let Some(generic) = parents.parent(expression).filter(|generic| {
        (generic.kind() == "generic_function"
            && generic.child_by_field_name("function") == Some(expression))
            || (generic.kind() == "generic_type"
                && generic.child_by_field_name("type") == Some(expression))
    }) {
        type_arguments_only |= generic.kind() == "generic_function";
        expression = generic;
    }
    let mut lists = Vec::new();
    // `new C(args) with T` does not parse as a `call_expression` under the
    // `instance_expression`: tree-sitter-scala wraps the first parent in an
    // `applied_constructor_type` that owns the argument list, and hangs that
    // off a `compound_type`. It is still a constructor application of `C`, so
    // its arguments are this reference's call-site shape (#1857). The same
    // node spells a parent constructor in an `extends` clause.
    if let Some(applied) = parents.parent(expression).filter(|parent| {
        parent.kind() == "applied_constructor_type" && parent.named_child(0) == Some(expression)
    }) {
        let mut cursor = applied.walk();
        if let Some(arguments) = applied
            .named_children(&mut cursor)
            .find(|child| child.kind() == "arguments")
        {
            let list = call_argument_list(arguments);
            if list.kind == ScalaCallArgumentListKind::Ordinary {
                leading_literal_argument_types = literal_argument_types(arguments, source);
            }
            lists.push(list);
        }
        expression = applied;
    }
    if let Some(instance) = parents
        .parent(expression)
        .filter(|parent| parent.kind() == "instance_expression")
    {
        let arguments = instance.child_by_field_name("arguments").or_else(|| {
            let mut cursor = instance.walk();
            instance
                .named_children(&mut cursor)
                .find(|child| child.kind() == "arguments")
        });
        if let Some(arguments) = arguments {
            let list = call_argument_list(arguments);
            if lists.is_empty() && list.kind == ScalaCallArgumentListKind::Ordinary {
                leading_literal_argument_types = literal_argument_types(arguments, source);
            }
            lists.push(list);
        } else {
            // `new T:` / `new T { ... }` has no `arguments` child, but it still
            // invokes the argumentless primary constructor.
            lists.push(ScalaCallArgumentList {
                arity: 0,
                kind: ScalaCallArgumentListKind::Ordinary,
            });
        }
        expression = instance;
    }
    while let Some(call) = parents.parent(expression) {
        if call.kind() != "call_expression"
            || call.child_by_field_name("function") != Some(expression)
        {
            break;
        }
        let arguments = call.child_by_field_name("arguments")?;
        let list = call_argument_list(arguments);
        if lists.is_empty() && list.kind == ScalaCallArgumentListKind::Ordinary {
            leading_literal_argument_types = literal_argument_types(arguments, source);
        }
        lists.push(list);
        type_arguments_only = false;
        expression = call;
    }
    if lists.is_empty() && type_arguments_only {
        lists.push(ScalaCallArgumentList {
            arity: 0,
            kind: ScalaCallArgumentListKind::Ordinary,
        });
    }
    (!lists.is_empty()).then_some(ScalaCallSiteShape {
        lists,
        leading_literal_argument_types,
        method_value_arity: None,
        method_value_parameter_types: None,
        method_value_parameter_types_authoritative: false,
        type_arguments_only,
    })
}

/// Builtin types of a plain `arguments` list's literal arguments.
/// `None` when the node is not a plain argument list or any argument is named:
/// named arguments may reorder positions, and a wrong positional mapping would
/// turn the conservative literal filter into false absences.
fn literal_argument_types(arguments: Node<'_>, source: &str) -> Option<Vec<Option<&'static str>>> {
    if arguments.kind() != "arguments" {
        return None;
    }
    let mut cursor = arguments.walk();
    let mut types = Vec::new();
    for argument in arguments
        .named_children(&mut cursor)
        .filter(|argument| is_semantic_call_argument(*argument))
    {
        if argument.kind() == "assignment_expression" {
            return None;
        }
        types.push(scala_literal_type_name(source, argument));
    }
    Some(types)
}

pub fn applied_expression_for_reference(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    if parent.kind() == "infix_expression" && parent.child_by_field_name("operator") == Some(node) {
        return Some(parent);
    }
    let mut expression = field_expression_for_member(node).unwrap_or(node);
    while let Some(generic) = expression.parent().filter(|generic| {
        (generic.kind() == "generic_function"
            && generic.child_by_field_name("function") == Some(expression))
            || (generic.kind() == "generic_type"
                && generic.child_by_field_name("type") == Some(expression))
    }) {
        expression = generic;
    }
    let mut applied = None;
    if let Some(instance) = expression
        .parent()
        .filter(|parent| parent.kind() == "instance_expression")
    {
        expression = instance;
        applied = Some(instance);
    }
    while let Some(call) = expression.parent() {
        if call.kind() != "call_expression"
            || call.child_by_field_name("function") != Some(expression)
        {
            break;
        }
        expression = call;
        applied = Some(call);
    }
    applied
}

fn call_argument_list(arguments: Node<'_>) -> ScalaCallArgumentList {
    if matches!(
        arguments.kind(),
        "block" | "indented_block" | "case_block" | "colon_argument"
    ) {
        return ScalaCallArgumentList {
            arity: 1,
            kind: ScalaCallArgumentListKind::Block,
        };
    }
    let mut children = arguments.walk();
    let kind = if arguments
        .children(&mut children)
        .any(|child| matches!(child.kind(), "using" | "implicit"))
    {
        ScalaCallArgumentListKind::Contextual
    } else {
        ScalaCallArgumentListKind::Ordinary
    };
    let mut named = arguments.walk();
    ScalaCallArgumentList {
        arity: arguments
            .named_children(&mut named)
            .filter(|argument| is_semantic_call_argument(*argument))
            .count(),
        kind,
    }
}

pub fn is_semantic_call_argument(node: Node<'_>) -> bool {
    !matches!(node.kind(), "comment" | "block_comment")
}

/// Which end of one declared list's arity range the written list missed.
fn scala_list_arity_mismatch(declared: CallableArity, actual: usize) -> ScalaCallShapeMismatch {
    debug_assert!(!declared.accepts(actual));
    if actual < declared.required() {
        ScalaCallShapeMismatch::ListArityBelow
    } else {
        ScalaCallShapeMismatch::ListArityAbove
    }
}

pub fn scala_call_shape_relation(
    declared: &[ScalaCallableParameterList],
    result: ScalaDeclaredResult,
    actual: &ScalaCallSiteShape,
) -> ScalaCallShapeRelation {
    if actual.type_arguments_only {
        return if declared
            .iter()
            .all(|list| list.kind == ScalaParameterListKind::Contextual)
        {
            ScalaCallShapeRelation::Complete
        } else {
            ScalaCallShapeRelation::Incompatible(ScalaCallShapeMismatch::TypeArgumentsOnly)
        };
    }
    if actual.lists.len() == 1
        && actual.lists[0].kind == ScalaCallArgumentListKind::Ordinary
        && actual.lists[0].arity == 0
        && !declared.is_empty()
        && declared
            .iter()
            .all(|list| list.kind == ScalaParameterListKind::Contextual)
    {
        return ScalaCallShapeRelation::Complete;
    }

    // Every declared parameter list is filled, so the lists that are left apply
    // the RESULT of the call (#1853): `def transform(flag: Boolean): Int => Int`
    // is written `transform(true)(x)`, and `def transform: Int => Int` is
    // written `transform(x)`. Only a result no type could make applicable
    // rejects the site.
    let applies_result = |remaining: usize| {
        if result.accepts_application_lists(remaining) {
            ScalaCallShapeRelation::Complete
        } else {
            ScalaCallShapeRelation::Incompatible(ScalaCallShapeMismatch::ListShape)
        }
    };

    let mut declared_index = 0usize;
    for (position, actual_list) in actual.lists.iter().enumerate() {
        match actual_list.kind {
            ScalaCallArgumentListKind::Ordinary | ScalaCallArgumentListKind::Block => {
                while declared.get(declared_index).is_some_and(|list| {
                    list.kind == ScalaParameterListKind::Contextual
                        && declared[declared_index + 1..]
                            .iter()
                            .any(|remaining| remaining.kind == ScalaParameterListKind::Explicit)
                }) {
                    declared_index += 1;
                }
                let Some(declared_list) = declared.get(declared_index) else {
                    return applies_result(actual.lists.len() - position);
                };
                if !matches!(
                    declared_list.kind,
                    ScalaParameterListKind::Explicit | ScalaParameterListKind::Contextual
                ) {
                    return ScalaCallShapeRelation::Incompatible(ScalaCallShapeMismatch::ListShape);
                }
                if !declared_list.arity.accepts(actual_list.arity) {
                    return ScalaCallShapeRelation::Incompatible(scala_list_arity_mismatch(
                        declared_list.arity,
                        actual_list.arity,
                    ));
                }
            }
            ScalaCallArgumentListKind::Contextual => {
                let Some(declared_list) = declared.get(declared_index) else {
                    return applies_result(actual.lists.len() - position);
                };
                if declared_list.kind != ScalaParameterListKind::Contextual {
                    return ScalaCallShapeRelation::Incompatible(ScalaCallShapeMismatch::ListShape);
                }
                if !declared_list.arity.accepts(actual_list.arity) {
                    return ScalaCallShapeRelation::Incompatible(scala_list_arity_mismatch(
                        declared_list.arity,
                        actual_list.arity,
                    ));
                }
            }
        }
        declared_index += 1;
    }

    let remaining = &declared[declared_index..];
    if remaining
        .iter()
        .all(|list| list.kind == ScalaParameterListKind::Contextual)
    {
        return ScalaCallShapeRelation::Complete;
    }
    let mut explicit = remaining
        .iter()
        .filter(|list| list.kind == ScalaParameterListKind::Explicit);
    let Some(next) = explicit.next() else {
        return ScalaCallShapeRelation::Complete;
    };
    if explicit.next().is_some() {
        return ScalaCallShapeRelation::Incompatible(ScalaCallShapeMismatch::UnfillableRemainder);
    }
    ScalaCallShapeRelation::Partial {
        next_explicit_arity: next.arity,
    }
}

/// Why one declared alternative does not admit a call site (#1478 M3), or
/// `None` when it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalaCallableMismatch {
    /// The site names a different callable namespace: a construction site
    /// reached an ordinary method, or an ordinary call reached a constructor.
    Role,
    /// The declared parameter lists cannot accept the written argument lists.
    Shape(ScalaCallShapeMismatch),
    /// The site writes fewer argument lists than the declaration needs, and the
    /// function arity the site expects of the result refutes the partial
    /// application.
    MethodValueArity,
    /// The site partially applies the callable, which Scala admits only when
    /// the callable is the sole one in scope. Another same-named callable makes
    /// the partial application undecidable, so it is not admitted.
    PartialApplication,
    /// No argument list is written at the site at all, and the declaration
    /// requires one.
    NoCallShape,
}

fn partial_callable_shape_is_candidate(
    next_explicit_arity: CallableArity,
    actual: &ScalaCallSiteShape,
    policy: ScalaCallableUsePolicy,
) -> bool {
    policy == ScalaCallableUsePolicy::OrdinaryMethod
        && actual
            .method_value_arity
            .is_none_or(|arity| next_explicit_arity.accepts(arity))
}

/// The single admission decision for one declared shape against one call site.
///
/// [`scala_callable_shape_matches`] is exactly this answer read as a boolean,
/// so the resolver's decision and the reason a row publishes are one
/// computation rather than two that could drift.
pub fn scala_callable_shape_mismatch(
    declared: &[ScalaCallableParameterList],
    result: ScalaDeclaredResult,
    actual: Option<&ScalaCallSiteShape>,
    policy: ScalaCallableUsePolicy,
    unique_callable: bool,
) -> Option<ScalaCallableMismatch> {
    let Some(actual) = actual else {
        let admits = declared.first().is_none_or(|list| list.arity.total() == 0)
            || policy == ScalaCallableUsePolicy::OrdinaryMethod && unique_callable;
        return (!admits).then_some(ScalaCallableMismatch::NoCallShape);
    };
    match scala_call_shape_relation(declared, result, actual) {
        ScalaCallShapeRelation::Incompatible(mismatch) => {
            Some(ScalaCallableMismatch::Shape(mismatch))
        }
        ScalaCallShapeRelation::Complete => None,
        ScalaCallShapeRelation::Partial {
            next_explicit_arity,
        } => {
            // Fewer application lists than declared is partial application, and
            // the site's expected function arity refutes it only when that
            // arity is known (#1853): `xs.map(render("p"))` on an unresolved
            // receiver proves nothing about the function `map` wants, and an
            // unproven arity is not a mismatch.
            let candidate =
                partial_callable_shape_is_candidate(next_explicit_arity, actual, policy);
            if !candidate {
                Some(ScalaCallableMismatch::MethodValueArity)
            } else if unique_callable {
                None
            } else {
                Some(ScalaCallableMismatch::PartialApplication)
            }
        }
    }
}

pub fn scala_callable_shape_matches(
    declared: &[ScalaCallableParameterList],
    result: ScalaDeclaredResult,
    actual: Option<&ScalaCallSiteShape>,
    policy: ScalaCallableUsePolicy,
    unique_callable: bool,
) -> bool {
    scala_callable_shape_mismatch(declared, result, actual, policy, unique_callable).is_none()
}

/// Why one alternative of one declaration does not admit the site, or `None`
/// when it does.
pub fn scala_callable_alternative_mismatch(
    declared_role: ScalaCallableRole,
    declared_shape: &[ScalaCallableParameterList],
    declared_result: ScalaDeclaredResult,
    actual: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
    unique_callable: bool,
) -> Option<ScalaCallableMismatch> {
    if !site_role.accepts(declared_role) {
        return Some(ScalaCallableMismatch::Role);
    }
    scala_callable_shape_mismatch(
        declared_shape,
        declared_result,
        actual,
        site_role.use_policy(),
        unique_callable,
    )
}

pub fn scala_callable_alternative_matches(
    declared_role: ScalaCallableRole,
    declared_shape: &[ScalaCallableParameterList],
    declared_result: ScalaDeclaredResult,
    actual: Option<&ScalaCallSiteShape>,
    site_role: ScalaCallableSiteRole,
    unique_callable: bool,
) -> bool {
    scala_callable_alternative_mismatch(
        declared_role,
        declared_shape,
        declared_result,
        actual,
        site_role,
        unique_callable,
    )
    .is_none()
}

/// Whether the site writes exactly the argument lists this ordinary
/// declaration declares, so the reference is an application of the method
/// itself.
///
/// Scala inserts `.apply` on a value only where no method applies, so a
/// same-named `val` is not a denotation of a site this answers `true` for. The
/// mirror rule holds without an argument list: a `def` that shares a `val`'s
/// name must take parameters, so a reference that writes none cannot be that
/// `def`. Together the two are the forward half of the shape test the inverse
/// index reads from the call node (`member_blocks_callable_lookup_for_call`,
/// #2081); the unapplied half is the `unique_callable` premise of
/// [`scala_callable_shape_mismatch`], which a competing term field withdraws.
pub fn scala_callable_completes_call(
    declared_role: ScalaCallableRole,
    declared_shape: &[ScalaCallableParameterList],
    declared_result: ScalaDeclaredResult,
    actual: &ScalaCallSiteShape,
) -> bool {
    declared_role == ScalaCallableRole::Ordinary
        && scala_call_shape_relation(declared_shape, declared_result, actual)
            == ScalaCallShapeRelation::Complete
}

pub fn scala_callable_alternative_is_candidate(
    declared_role: ScalaCallableRole,
    declared_shape: &[ScalaCallableParameterList],
    declared_result: ScalaDeclaredResult,
    actual: &ScalaCallSiteShape,
    site_role: ScalaCallableSiteRole,
) -> bool {
    site_role.accepts(declared_role)
        && scala_callable_shape_is_candidate(
            declared_shape,
            declared_result,
            actual,
            site_role.use_policy(),
        )
}

pub fn scala_callable_shape_is_candidate(
    declared: &[ScalaCallableParameterList],
    result: ScalaDeclaredResult,
    actual: &ScalaCallSiteShape,
    policy: ScalaCallableUsePolicy,
) -> bool {
    match scala_call_shape_relation(declared, result, actual) {
        ScalaCallShapeRelation::Incompatible(_) => false,
        ScalaCallShapeRelation::Complete => true,
        ScalaCallShapeRelation::Partial {
            next_explicit_arity,
        } => {
            // Fewer application lists than declared is partial application, and
            // the site's expected function arity refutes it only when that
            // arity is known (#1853): `xs.map(render("p"))` on an unresolved
            // receiver proves nothing about the function `map` wants, and an
            // unproven arity is not a mismatch. `scala_callable_shape_matches`
            // still requires the partially applied callable to be the only one.
            partial_callable_shape_is_candidate(next_explicit_arity, actual, policy)
        }
    }
}

/// Whether a Scala terminal states a reference role the grammar still spells
/// out inside a parser-recovery subtree (#2085).
///
/// tree-sitter-scala loses whole template bodies to error recovery on Scala 3
/// source it cannot parse: a mixed alphanumeric/operator method name such as
/// `def be_==/(...)` wraps every sibling definition of the enclosing trait in
/// one ERROR node, and the soft keyword `export` used as a member name
/// (`DatasetArea.export(domain)`) wraps the selection it appears in. The
/// declarations inside that ERROR keep their fields -- `parameters`,
/// `class_parameters`, `extends_clause`, `field_expression` -- so the reference
/// roles below are exactly as well stated there as outside it, and the inverse
/// usage scan reports occurrences from them. Census membership must hold those
/// occurrences or a valid inverse hit counts as unbacked.
///
/// Only these roles. An identifier that recovery merely left lying around says
/// nothing structural, and admitting it would let membership back an inverse
/// hit that no source occurrence supports.
///
/// Declaration binders are NOT among them: a `type` (or `opaque type`)
/// definition writes its name as the one `type_identifier` that binds rather
/// than refers, and every other Scala binder -- a class, trait, object, `def`,
/// `val`, parameter, class parameter or type parameter name -- is an
/// `identifier` in a `name` field. Neither shape can enter membership here.
pub fn is_recovered_membership_reference(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match node.kind() {
        // Scala gives type positions their own token, so a `type_identifier` is
        // a type reference wherever it appears: a parameter or class-parameter
        // type, a `def` return type, a type argument, a bound, an
        // `extends`/`with` supertype. The single exception is the name a
        // `type` definition binds.
        "type_identifier" => {
            !(parent.kind() == "type_definition"
                && parent.child_by_field_name("name") == Some(node))
        }
        // The qualifier of a member selection names the value the member is
        // read from, which is a reference at every occurrence.
        "identifier" => {
            parent.kind() == "field_expression" && parent.child_by_field_name("value") == Some(node)
        }
        _ => false,
    }
}

pub fn named_argument_invocation_owner(node: Node<'_>) -> Option<Node<'_>> {
    named_argument_invocation_owner_with_parents(node, &ParentIndex::unindexed())
}

pub fn named_argument_label_owner(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "identifier")
        .then(|| named_argument_invocation_owner(node))
        .flatten()
}

pub fn named_argument_invocation_owner_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Option<Node<'tree>> {
    let assignment = parents.parent(node)?;
    if assignment.kind() != "assignment_expression"
        || assignment.child_by_field_name("left") != Some(node)
    {
        return None;
    }
    let arguments = parents.parent(assignment)?;
    if arguments.kind() != "arguments" {
        return None;
    }
    let invocation = parents.parent(arguments)?;
    match invocation.kind() {
        "call_expression" => invocation.child_by_field_name("function"),
        "instance_expression" => {
            let mut cursor = invocation.walk();
            invocation.named_children(&mut cursor).find(|child| {
                matches!(
                    child.kind(),
                    "type_identifier" | "stable_type_identifier" | "generic_type"
                )
            })
        }
        _ => None,
    }
}

/// Whether this assignment-shaped node is a Scala named argument rather than
/// a mutation of a local binding.
///
/// Tree-sitter represents both `call(name = value)` and
/// `new Type(name = value)` with an `assignment_expression` directly inside
/// the invocation's `arguments`. Binding inference must not refresh `name`
/// after visiting that node: the left side names a parameter/member of the
/// callee, not a value being reassigned in the current lexical scope.
pub fn is_scala_named_argument_assignment(node: Node<'_>) -> bool {
    crate::scala::structural::is_named_argument_assignment(node)
        && node
            .parent()
            .and_then(|arguments| arguments.parent())
            .is_some_and(|invocation| {
                matches!(invocation.kind(), "call_expression" | "instance_expression")
            })
}

pub fn terminal_invocation_owner_name(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        node = match node.kind() {
            "identifier" | "type_identifier" => return Some(node),
            "call_expression" | "generic_function" => node.child_by_field_name("function")?,
            "generic_type" => node.child_by_field_name("type")?,
            "field_expression" => node.child_by_field_name("field")?,
            "stable_type_identifier" => {
                let mut cursor = node.walk();
                node.named_children(&mut cursor).last()?
            }
            _ => return None,
        };
    }
}

/// Enclosing class/object/trait/enum/anonymous-instance declarations from the
/// innermost template to the outermost. This includes local templates that the
/// analyzer does not publish as global declarations.
pub fn enclosing_template_declarations(node: Node<'_>) -> Vec<Node<'_>> {
    enclosing_template_declarations_with_parents(node, &ParentIndex::unindexed())
}

pub fn enclosing_template_declarations_with_parents<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
) -> Vec<Node<'tree>> {
    let mut declarations = Vec::new();
    let mut current = node;
    while let Some(parent) = parents.parent(current) {
        if matches!(parent.kind(), "template_body" | "enum_body")
            && let Some(declaration) = parents.parent(parent)
            && matches!(
                declaration.kind(),
                "class_definition"
                    | "object_definition"
                    | "trait_definition"
                    | "enum_definition"
                    | "instance_expression"
            )
        {
            declarations.push(declaration);
        }
        current = parent;
    }
    declarations
}

/// Whether `node` names a lexically enclosing template rather than an
/// ordinary type or term.
///
/// Scala gives the qualifier in `private[X]` / `protected[X]` and the owner in
/// `X.this` this dedicated meaning. In particular, a same-named type member in
/// the template body cannot shadow `X` at either site.
pub fn is_enclosing_template_qualifier_reference(node: Node<'_>, source: &str) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "access_qualifier"
            || (is_owner_qualified_this(parent, source)
                && parent.child_by_field_name("value") == Some(node))
    })
}

pub fn template_self_types(declaration: Node<'_>) -> Vec<Node<'_>> {
    let mut declaration_cursor = declaration.walk();
    let Some(bound) = declaration
        .named_children(&mut declaration_cursor)
        .find(|child| matches!(child.kind(), "template_body" | "enum_body"))
        .and_then(|body| {
            let mut body_cursor = body.walk();
            body.named_children(&mut body_cursor)
                .find(|child| child.kind() == "self_type")
        })
        .and_then(|self_type| {
            let mut self_cursor = self_type.walk();
            let mut children = self_type.named_children(&mut self_cursor);
            let _binder = children.next()?;
            children.next()
        })
    else {
        return Vec::new();
    };
    if bound.kind() != "compound_type" {
        return vec![bound];
    }
    let mut cursor = bound.walk();
    bound
        .named_children(&mut cursor)
        .filter(|child| {
            !matches!(
                child.kind(),
                "annotation" | "structural_type" | "type_arguments"
            )
        })
        .collect()
}

/// Whether a template directly declares a term with `name`. For local
/// templates, such a declaration must conservatively block inherited-member
/// resolution because it has no globally indexed CodeUnit/signature.
pub fn template_direct_term_member_named(declaration: Node<'_>, name: &str, source: &str) -> bool {
    let mut declaration_cursor = declaration.walk();
    let Some(body) = declaration
        .named_children(&mut declaration_cursor)
        .find(|child| matches!(child.kind(), "template_body" | "enum_body"))
    else {
        return false;
    };
    let mut body_cursor = body.walk();
    body.named_children(&mut body_cursor).any(|child| {
        if matches!(
            child.kind(),
            "function_definition"
                | "function_declaration"
                | "object_definition"
                | "val_definition"
                | "val_declaration"
                | "var_definition"
                | "var_declaration"
        ) && child
            .child_by_field_name("name")
            .is_some_and(|node| node_text(node, source).trim() == name)
        {
            return true;
        }
        if !matches!(
            child.kind(),
            "val_definition" | "val_declaration" | "var_definition" | "var_declaration"
        ) {
            return false;
        }
        child
            .child_by_field_name("pattern")
            .is_some_and(|pattern| pattern_contains_identifier(pattern, name, source))
    })
}

fn pattern_contains_identifier(node: Node<'_>, name: &str, source: &str) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if matches!(current.kind(), "identifier" | "operator_identifier")
            && node_text(current, source).trim() == name
        {
            return true;
        }
        if current.kind() == "stable_identifier" {
            continue;
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(current, &mut stack);
    }
    false
}

pub fn is_declaration_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        if parent.kind() == "type_definition" {
            let mut cursor = parent.walk();
            return parent
                .named_children(&mut cursor)
                .find(|child| child.kind() == "identifier")
                == Some(node);
        }
        matches!(
            parent.kind(),
            "class_definition"
                | "object_definition"
                | "trait_definition"
                | "enum_definition"
                | "function_definition"
                | "function_declaration"
                | "parameter"
                | "class_parameter"
        ) && parent.child_by_field_name("name") == Some(node)
    })
}

/// The written terminal type name of a non-anonymous explicit construction.
/// Type arguments and qualifier prefixes remain ordinary type references.
pub fn explicit_constructor_reference(mut node: Node<'_>) -> bool {
    loop {
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.kind() {
            "stable_type_identifier" | "scoped_type_identifier"
                if parent.named_child(parent.named_child_count().saturating_sub(1))
                    == Some(node) => {}
            "generic_type" if parent.child_by_field_name("type") == Some(node) => {}
            "annotated_type" if parent.named_child(0) == Some(node) => {}
            "instance_expression" if parent.named_child(0) == Some(node) => {
                let mut cursor = parent.walk();
                return !parent
                    .named_children(&mut cursor)
                    .any(|child| matches!(child.kind(), "template_body" | "early_defs"));
            }
            _ => return false,
        }
        node = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    #[hardwon("#3393: bounded Scala source-facts cache evicted and recomputed resident facts")]
    fn scala_source_facts_cache_evicts_and_recomputes_under_pressure() {
        let source = r#"class Roleful(value: Int) {
  def this() = this(0)
  def this(text: String, flag: Boolean) = this(text.length)
}
object Roleful { def apply(using String): Roleful = new Roleful(0) }
"#;
        let prototype = Arc::new(scala_source_facts(source).expect("Scala source facts"));
        assert!(!prototype.callable_alternatives_by_range.is_empty());
        let mut expected_roles = prototype
            .callable_alternatives_by_range
            .values()
            .map(|alternative| alternative.role)
            .collect::<Vec<_>>();
        expected_roles.sort_by_key(|role| match role {
            ScalaCallableRole::Ordinary => 0,
            ScalaCallableRole::PrimaryConstructor => 1,
            ScalaCallableRole::SecondaryConstructor => 2,
        });
        assert_eq!(
            expected_roles,
            vec![
                ScalaCallableRole::Ordinary,
                ScalaCallableRole::PrimaryConstructor,
                ScalaCallableRole::SecondaryConstructor,
                ScalaCallableRole::SecondaryConstructor,
            ],
            "the fixture declares apply, a primary constructor, and two secondary constructors"
        );
        assert!(prototype.abstract_callable_ranges.is_empty());

        let root = std::env::temp_dir().join("bifrost-3393-scala-facts-cache");
        let files = (0..8)
            .map(|index| ProjectFile::new(root.clone(), format!("src/cache/file-{index:02}.scala")))
            .collect::<Vec<_>>();
        let cap = (crate::scala::graph::inverted::weight_scala_source_facts(&files[0], &prototype)
            as u64)
            .saturating_add(1024);
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(cap * 16);
        let cache =
            crate::scala::graph::inverted::new_scala_source_facts_cache_budgeted(&budget, cap);
        let constructions = AtomicUsize::new(0);
        let load = |file: ProjectFile| {
            cache.get_with(file, || {
                let facts = scala_source_facts(source).expect("Scala source facts");
                constructions.fetch_add(1, Ordering::Relaxed);
                Arc::new(facts)
            })
        };

        let first_facts = load(files[0].clone());
        assert_eq!(constructions.load(Ordering::Relaxed), 1);
        let first_hit = load(files[0].clone());
        assert_eq!(constructions.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&first_facts, &first_hit));
        for file in &files[1..] {
            load(file.clone());
        }
        assert!(cache.accounted_bytes() <= cap);
        let evicted_file = files
            .iter()
            .skip(1)
            .find(|file| !cache.contains(file))
            .expect("cache pressure evicted a resident Scala facts entry")
            .clone();
        let constructions_before_reload = constructions.load(Ordering::Relaxed);

        let restored_facts = load(evicted_file);
        let independently_parsed =
            Arc::new(scala_source_facts(source).expect("Scala source facts"));

        assert_eq!(
            constructions.load(Ordering::Relaxed),
            constructions_before_reload + 1,
            "an evicted miss invokes the real Scala facts producer"
        );
        assert!(!Arc::ptr_eq(&restored_facts, &independently_parsed));
        assert_eq!(
            restored_facts.callable_alternatives_by_range,
            independently_parsed.callable_alternatives_by_range
        );
        assert_eq!(
            restored_facts.field_type_paths_by_range,
            independently_parsed.field_type_paths_by_range
        );
        assert_eq!(
            restored_facts.type_alias_paths_by_range,
            independently_parsed.type_alias_paths_by_range
        );
        assert_eq!(
            restored_facts.stable_owner_ranges,
            independently_parsed.stable_owner_ranges
        );
        assert_eq!(restored_facts.enum_ranges, independently_parsed.enum_ranges);
        assert_eq!(
            restored_facts.case_class_ranges,
            independently_parsed.case_class_ranges
        );
        assert_eq!(
            restored_facts.abstract_callable_ranges,
            independently_parsed.abstract_callable_ranges
        );
        assert_eq!(
            restored_facts.generic_owner_facts_by_range,
            independently_parsed.generic_owner_facts_by_range
        );
        assert!(cache.accounted_bytes() <= cap);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3357: indexed Scala syntax diverged from native parent lookups after the startup/scan optimization"
    )]
    fn indexed_syntax_matches_native_parent_lookups() {
        let source = r#"package sample
object Outer {
  case class Item(value: Int)
  class Inner {
    def run[A](value: A)(using context: Context): A = value
    val result = run[Int](value = 1)(using context)
    val selected: Outer.Item = Outer.Item(1)
    val method = transform _
    val matched = selected match {
      case Outer.Item(value) => value
      case other: Outer.Item => other.value
    }
  }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let parents = ParentIndex::new(tree.root_node());
        let binder_start = source
            .find("case Outer.Item(value)")
            .expect("extractor pattern")
            + "case Outer.Item(".len();
        let qualified_type_start = source
            .find("selected: Outer.Item")
            .expect("qualified type annotation")
            + "selected: Outer.".len();
        let mut saw_expected_binder = false;
        let mut saw_expected_qualified_type = false;
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.start_byte() == binder_start && node.kind() == "identifier" {
                assert_eq!(node_text(node, source), "value");
                assert!(is_scala_case_pattern_binder_with_parents(
                    node, source, &parents
                ));
                saw_expected_binder = true;
            }
            if node.start_byte() == qualified_type_start {
                let reference =
                    qualified_stable_type_reference_with_parents(node, source, &parents)
                        .expect("Outer.Item type reference");
                assert_eq!(reference.segments, vec!["Outer", "Item"]);
                assert_eq!(reference.role, ScalaQualifiedStableTypeRole::Type);
                saw_expected_qualified_type = true;
            }
            assert_eq!(
                is_scala_case_pattern_binder_with_parents(node, source, &parents),
                is_scala_case_pattern_binder(node, source),
                "case binder at {node:?}"
            );
            assert_eq!(
                qualified_stable_type_reference_with_parents(node, source, &parents)
                    .map(|reference| (reference.segments, reference.expression, reference.role)),
                qualified_stable_type_reference(node, source).map(|reference| (
                    reference.segments,
                    reference.expression,
                    reference.role
                )),
                "qualified type at {node:?}"
            );
            assert_eq!(
                stable_identifier_reference_with_parents(node, source, &parents)
                    .map(|reference| reference.segments),
                stable_identifier_reference(node, source).map(|reference| reference.segments),
                "stable identifier at {node:?}"
            );
            assert_eq!(
                is_extractor_reference_with_parents(node, &parents),
                is_extractor_reference(node),
                "extractor at {node:?}"
            );
            assert_eq!(
                is_call_function_reference_with_parents(node, &parents),
                is_call_function_reference(node),
                "call function at {node:?}"
            );
            assert_eq!(
                is_qualified_stable_root_with_parents(node, &parents),
                is_qualified_stable_root(node),
                "qualified stable root at {node:?}"
            );
            assert_eq!(
                is_scala_class_reference_with_parents(node, source, &parents),
                is_scala_class_reference(node, source),
                "Scala class reference at {node:?}"
            );
            assert_eq!(
                is_stable_type_qualifier_with_parents(node, &parents),
                is_stable_type_qualifier(node),
                "stable type qualifier at {node:?}"
            );
            assert_eq!(
                is_infix_pattern_operator_with_parents(node, &parents),
                is_infix_pattern_operator(node),
                "infix pattern operator at {node:?}"
            );
            assert_eq!(
                stable_type_qualifier_with_parents(node, source, &parents),
                stable_type_qualifier(node, source),
                "stable qualifier path at {node:?}"
            );
            assert_eq!(
                field_expression_for_member_with_parents(node, &parents),
                field_expression_for_member(node),
                "field expression at {node:?}"
            );
            assert_eq!(
                call_site_shape_for_reference_with_parents(node, &parents, source),
                call_site_shape_for_reference(node, source),
                "call shape at {node:?}"
            );
            assert_eq!(
                call_arities_for_reference_with_parents(node, &parents, source),
                call_arities_for_reference(node, source),
                "call arities at {node:?}"
            );
            assert_eq!(
                named_argument_invocation_owner_with_parents(node, &parents),
                named_argument_invocation_owner(node),
                "named argument at {node:?}"
            );
            assert_eq!(
                enclosing_template_declarations_with_parents(node, &parents),
                enclosing_template_declarations(node),
                "enclosing templates at {node:?}"
            );
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
        }
        assert!(
            saw_expected_binder,
            "the expected case binder node was visited"
        );
        assert!(
            saw_expected_qualified_type,
            "the expected qualified type node was visited"
        );
    }

    fn explicit(arity: usize) -> ScalaCallableParameterList {
        ScalaCallableParameterList::explicit(CallableArity::exact(arity))
    }

    fn contextual(arity: usize) -> ScalaCallableParameterList {
        ScalaCallableParameterList {
            arity: CallableArity::exact(arity),
            kind: ScalaParameterListKind::Contextual,
        }
    }

    #[test]
    fn enclosing_template_qualifiers_follow_parser_context() {
        let source = r#"trait Commands {
  private[Commands] def restricted(): Unit = ()
  def member: Commands = Commands.this
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let mut qualifier_offsets = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "identifier" | "type_identifier")
                && node_text(node, source) == "Commands"
                && is_enclosing_template_qualifier_reference(node, source)
            {
                qualifier_offsets.push(node.start_byte());
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        qualifier_offsets.sort_unstable();
        assert_eq!(qualifier_offsets.len(), 2, "{}", tree.root_node().to_sexp());
    }

    #[test]
    #[hardwon("#663: Scala inverse usage missed inherited calls with contextual argument lists")]
    fn call_site_shape_treats_blocks_as_one_argument_and_records_using_lists() {
        let source = r#"object Use:
  val block = run {
    val first = 1
    val second = 2
    first + second
  }
  val contextual = run(1)(using context)
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "identifier" && node_text(node, source) == "run" {
                calls.push(node);
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }
        assert_eq!(calls.len(), 2);
        let block = call_site_shape_for_reference(calls[0], source).expect("block call shape");
        assert_eq!(
            block.lists,
            [ScalaCallArgumentList {
                arity: 1,
                kind: ScalaCallArgumentListKind::Block,
            }]
        );
        let contextual =
            call_site_shape_for_reference(calls[1], source).expect("contextual call shape");
        assert_eq!(
            contextual.lists,
            [
                ScalaCallArgumentList {
                    arity: 1,
                    kind: ScalaCallArgumentListKind::Ordinary,
                },
                ScalaCallArgumentList {
                    arity: 1,
                    kind: ScalaCallArgumentListKind::Contextual,
                },
            ]
        );
    }

    #[test]
    #[hardwon("#663: Scala inverse usage missed inherited calls with contextual argument lists")]
    fn call_shape_aligns_contextual_lists_and_requires_proven_partial_use() {
        let ordinary = ScalaCallArgumentList {
            arity: 1,
            kind: ScalaCallArgumentListKind::Ordinary,
        };
        let empty = ScalaCallArgumentList {
            arity: 0,
            kind: ScalaCallArgumentListKind::Ordinary,
        };
        let supplied = ScalaCallSiteShape {
            lists: vec![ordinary],
            leading_literal_argument_types: None,
            method_value_arity: None,
            method_value_parameter_types: None,
            method_value_parameter_types_authoritative: false,
            type_arguments_only: false,
        };
        assert_eq!(
            scala_call_shape_relation(
                &[contextual(1), explicit(1), contextual(2)],
                ScalaDeclaredResult::UNDECLARED,
                &supplied,
            ),
            ScalaCallShapeRelation::Complete
        );
        assert_eq!(
            scala_call_shape_relation(
                &[contextual(1), explicit(1)],
                ScalaDeclaredResult::UNDECLARED,
                &supplied,
            ),
            ScalaCallShapeRelation::Complete
        );
        assert_eq!(
            scala_call_shape_relation(
                &[contextual(1)],
                ScalaDeclaredResult::UNDECLARED,
                &ScalaCallSiteShape {
                    lists: vec![empty],
                    leading_literal_argument_types: None,
                    method_value_arity: None,
                    method_value_parameter_types: None,
                    method_value_parameter_types_authoritative: false,
                    type_arguments_only: false,
                }
            ),
            ScalaCallShapeRelation::Complete
        );
        assert_eq!(
            scala_call_shape_relation(
                &[contextual(1)],
                ScalaDeclaredResult::UNDECLARED,
                &ScalaCallSiteShape {
                    lists: vec![ordinary],
                    leading_literal_argument_types: None,
                    method_value_arity: None,
                    method_value_parameter_types: None,
                    method_value_parameter_types_authoritative: false,
                    type_arguments_only: false,
                }
            ),
            ScalaCallShapeRelation::Complete
        );
        assert_eq!(
            scala_call_shape_relation(
                &[explicit(1), contextual(1)],
                ScalaDeclaredResult::UNDECLARED,
                &ScalaCallSiteShape {
                    lists: vec![ordinary, ordinary],
                    leading_literal_argument_types: None,
                    method_value_arity: None,
                    method_value_parameter_types: None,
                    method_value_parameter_types_authoritative: false,
                    type_arguments_only: false,
                }
            ),
            ScalaCallShapeRelation::Complete
        );
        assert_eq!(
            scala_call_shape_relation(
                &[contextual(1), explicit(1)],
                ScalaDeclaredResult::UNDECLARED,
                &ScalaCallSiteShape {
                    lists: vec![ordinary],
                    leading_literal_argument_types: None,
                    method_value_arity: None,
                    method_value_parameter_types: None,
                    method_value_parameter_types_authoritative: false,
                    type_arguments_only: false,
                }
            ),
            ScalaCallShapeRelation::Complete
        );

        let partial = ScalaCallSiteShape {
            lists: vec![ordinary],
            leading_literal_argument_types: None,
            method_value_arity: Some(1),
            method_value_parameter_types: None,
            method_value_parameter_types_authoritative: false,
            type_arguments_only: false,
        };
        assert_eq!(
            scala_call_shape_relation(
                &[explicit(1), explicit(1)],
                ScalaDeclaredResult::UNDECLARED,
                &partial,
            ),
            ScalaCallShapeRelation::Partial {
                next_explicit_arity: CallableArity::exact(1)
            }
        );
        assert!(scala_callable_shape_matches(
            &[explicit(1), explicit(1)],
            ScalaDeclaredResult::UNDECLARED,
            Some(&partial),
            ScalaCallableUsePolicy::OrdinaryMethod,
            true,
        ));
        assert!(!scala_callable_shape_matches(
            &[explicit(1), explicit(1)],
            ScalaDeclaredResult::UNDECLARED,
            Some(&partial),
            ScalaCallableUsePolicy::OrdinaryMethod,
            false,
        ));
        assert!(!scala_callable_shape_matches(
            &[explicit(1), explicit(1)],
            ScalaDeclaredResult::UNDECLARED,
            Some(&partial),
            ScalaCallableUsePolicy::CompleteCall,
            true,
        ));
    }

    #[test]
    #[hardwon(
        "#661: Scala inverse usage confused pattern binders with type, extractor, operator, and label references"
    )]
    fn pattern_binders_exclude_types_extractors_operators_and_named_labels() {
        let source = r#"object Patterns {
  def read(value: Any): Any = value match {
    case owner: owner.Nested if owner != null => owner
    case captured @ Root.Box(label = nested, pair = (left, right)) => captured
    case head :: tail => tail
    case given Root.Context => value
  }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let mut actual = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "case_clause"
                && let Some(pattern) = node.child_by_field_name("pattern")
            {
                actual.push(scala_pattern_binder_names(pattern, source));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        actual.reverse();

        assert_eq!(
            actual,
            vec![
                vec!["owner"],
                vec!["captured", "nested", "left", "right"],
                vec!["head", "tail"],
                Vec::<&str>::new(),
            ],
            "{}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c8261aa3985f: Scala parameterized enum cases lost their primary-constructor source facts"
    )]
    fn parameterized_enum_case_records_primary_constructor_source_facts() {
        let source = r#"trait Tagged
enum Event:
  case Idle extends Tagged
  case Data(id: Int, label: String = "default")
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let mut simple_case = None;
        let mut full_case = None;
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "simple_enum_case" => simple_case = Some(node),
                "full_enum_case" => full_case = Some(node),
                _ => {}
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        let simple_case = simple_case.expect("simple enum case");
        let full_case = full_case.expect("full enum case");

        let facts = scala_source_facts(source).expect("Scala source facts");
        let simple_range = (simple_case.start_byte(), simple_case.end_byte());
        assert_eq!(node_text(simple_case, source), "Idle extends Tagged");
        assert!(
            !facts
                .callable_alternatives_by_range
                .contains_key(&simple_range)
        );
        assert!(!facts.case_class_ranges.contains(&simple_range));

        let range = (full_case.start_byte(), full_case.end_byte());
        assert_eq!(
            node_text(full_case, source),
            "Data(id: Int, label: String = \"default\")"
        );
        let callable = facts
            .callable_alternatives_by_range
            .get(&range)
            .expect("enum case constructor facts");
        assert_eq!(callable.role, ScalaCallableRole::PrimaryConstructor);
        assert_eq!(callable.shape.len(), 1);
        assert!(callable.shape[0].arity.accepts(1));
        assert!(callable.shape[0].arity.accepts(2));
        assert!(!callable.shape[0].arity.accepts(0));
        assert_eq!(callable.parameter_defaults, vec![vec![false, true]]);
        assert!(facts.case_class_ranges.contains(&range));
    }

    #[test]
    #[hardwon("#662: Scala inverse usage missed companion apply and infix-lowered calls")]
    fn callable_roles_precede_shape_matching_for_primary_and_secondary_construction() {
        let source = r#"class Roleful(value: Int) {
  def this() = this(0)
  def this(text: String, flag: Boolean) = this(text.length)
}
object Roleful { def apply(using String): Roleful = new Roleful(0) }
"#;
        let facts = scala_source_facts(source).expect("Scala source facts");
        let mut roles = facts
            .callable_alternatives_by_range
            .values()
            .map(|alternative| (alternative.role, alternative.shape.len()))
            .collect::<Vec<_>>();
        roles.sort_by_key(|(role, lists)| {
            let role = match role {
                ScalaCallableRole::Ordinary => 0,
                ScalaCallableRole::PrimaryConstructor => 1,
                ScalaCallableRole::SecondaryConstructor => 2,
            };
            (role, *lists)
        });
        assert_eq!(
            roles,
            vec![
                (ScalaCallableRole::Ordinary, 1),
                (ScalaCallableRole::PrimaryConstructor, 1),
                (ScalaCallableRole::SecondaryConstructor, 1),
                (ScalaCallableRole::SecondaryConstructor, 1),
            ]
        );

        let zero = ScalaCallSiteShape::ordinary(&[0]);
        let declared = [ScalaCallableParameterList::explicit(CallableArity::exact(
            0,
        ))];
        assert!(scala_callable_alternative_matches(
            ScalaCallableRole::SecondaryConstructor,
            &declared,
            ScalaDeclaredResult::UNDECLARED,
            Some(&zero),
            ScalaCallableSiteRole::ExplicitConstruction,
            false,
        ));
        assert!(!scala_callable_alternative_matches(
            ScalaCallableRole::SecondaryConstructor,
            &declared,
            ScalaDeclaredResult::UNDECLARED,
            Some(&zero),
            ScalaCallableSiteRole::PrimaryConstruction,
            false,
        ));
        assert!(!scala_callable_alternative_matches(
            ScalaCallableRole::SecondaryConstructor,
            &declared,
            ScalaDeclaredResult::UNDECLARED,
            Some(&zero),
            ScalaCallableSiteRole::Ordinary,
            false,
        ));
    }

    #[test]
    fn package_context_index_preserves_only_parser_active_prefixes() {
        let source = r#"package scala.collection
package immutable
object Use { val value = new ArrayOps(1) }
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let index = ScalaPackageContextIndex::new(tree.root_node(), source);
        let mut cursor = 0;
        assert_eq!(
            index.advance_to(source.find("ArrayOps").unwrap(), &mut cursor),
            ["scala.collection", "scala.collection.immutable"]
        );

        let dotted =
            "package scala.collection.immutable\nobject Use { val value = new ArrayOps(1) }\n";
        let tree = parser.parse(dotted, None).expect("Scala tree");
        let index = ScalaPackageContextIndex::new(tree.root_node(), dotted);
        let mut cursor = 0;
        assert_eq!(
            index.advance_to(dotted.find("ArrayOps").unwrap(), &mut cursor),
            ["scala.collection.immutable"]
        );
    }

    #[test]
    #[hardwon(
        "#661: Scala inverse usage missed selections, stable terms, and qualified type references"
    )]
    fn qualified_stable_type_roles_follow_parser_structure() {
        let source = r#"object Use {
  val applied = Structure.Value(1)
  def extracted(value: Any): Any = value match { case Structure.Value(number) => number }
  val created = new Structure.Value(1)
  val generic = new Structure.Box[Int](1)
  val typed: Structure.Value = ???
  val packageTyped: model.Structure.Value = ???
}
enum Token:
  case Number(value: Int)
object EnumUse:
  def invalid(token: Token): Int = token match
    case Token.Number(first, second) => first + second
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala tree");
        let mut value_roles = Vec::new();
        let mut box_roles = Vec::new();
        let mut package_paths = Vec::new();
        let mut extractor_shapes = Vec::new();
        let mut enum_extractor_shapes = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "identifier" | "type_identifier")
                && let Some(reference) = qualified_stable_type_reference(node, source)
            {
                match node_text(node, source) {
                    "Value" => {
                        if reference
                            .segments
                            .first()
                            .is_some_and(|root| root == "model")
                        {
                            package_paths.push(reference.segments.clone());
                        }
                        if reference.role == ScalaQualifiedStableTypeRole::Extractor {
                            extractor_shapes
                                .push(call_site_shape_for_reference(reference.expression, source));
                        }
                        value_roles.push(reference.role);
                    }
                    "Box" => box_roles.push(reference.role),
                    "Number" if reference.role == ScalaQualifiedStableTypeRole::Extractor => {
                        enum_extractor_shapes
                            .push(call_site_shape_for_reference(reference.expression, source));
                    }
                    _ => {}
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        value_roles.sort();
        assert_eq!(
            value_roles,
            vec![
                ScalaQualifiedStableTypeRole::Type,
                ScalaQualifiedStableTypeRole::Type,
                ScalaQualifiedStableTypeRole::Apply,
                ScalaQualifiedStableTypeRole::Extractor,
                ScalaQualifiedStableTypeRole::Constructor,
            ],
            "{}",
            tree.root_node().to_sexp(),
        );
        assert_eq!(package_paths, vec![vec!["model", "Structure", "Value"]]);
        assert_eq!(box_roles, vec![ScalaQualifiedStableTypeRole::Constructor]);
        assert_eq!(
            extractor_shapes,
            vec![Some(ScalaCallSiteShape::ordinary(&[1]))],
            "{}",
            tree.root_node().to_sexp(),
        );
        assert_eq!(
            enum_extractor_shapes,
            vec![Some(ScalaCallSiteShape::ordinary(&[2]))],
            "{}",
            tree.root_node().to_sexp(),
        );
    }
}
