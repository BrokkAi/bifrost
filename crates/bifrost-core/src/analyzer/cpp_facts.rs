//! Canonical declaration properties captured by the C/C++ primary producer.

pub use super::cpp_range_facts::{
    CppArrayStorage, CppLoopDirection, CppRangeFact, CppRangeFactOutcome, CppRangeRule,
};
pub use super::statement_facts::*;

use super::model::{CppTemplateExpression, StructuredTypeName};
use super::source_facts::{SourceDeclarationId, SourceOccurrenceId};

pub use super::cpp_class_facts::*;
pub use super::cpp_expression_facts::*;
pub use super::cpp_initializer_facts::{
    CppInitializerAccessKind, CppInitializerCandidate, CppInitializerCandidates,
    CppInitializerSyntaxVerdict,
};
pub use super::cpp_provenance::{
    CppProvenanceFact, CppProvenanceOutcome, CppProvenanceRule, CppProvenanceStorage,
};
use super::structural::native_obligation::NativeResultObligation;

/// The native C/C++ obligation proof for one resolved callable and result
/// port. `Open` is retained by the query surface so missing declaration or
/// return-type evidence cannot become a clean absence claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppNativeObligationProof {
    Obligation(NativeResultObligation),
    /// A nodiscard base declaration supplies the virtual-family contract. The
    /// RQL dispatcher may still leave a virtual site open because it cannot
    /// name every override; the base contract is enough for that family.
    BaseContract(NativeResultObligation),
    NoObligation,
    Open(&'static str),
}

pub const CPP_SOURCE_FACTS_VERSION: i64 = 2;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CppOccurrenceRole {
    DeclarationOnly,
    Definition,
    Both,
    #[default]
    Unknown,
}

impl CppOccurrenceRole {
    pub fn api_label(self) -> Option<&'static str> {
        match self {
            Self::DeclarationOnly => Some("declaration"),
            Self::Definition => Some("definition"),
            Self::Both | Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppGuardSet {
    pub nodes: Vec<CppGuardNode>,
    pub roots: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CppGuardNode {
    Defined(String),
    Undefined(String),
    Boolean(usize),
    Expression(String),
    NegatedExpression(String),
    Constant(bool),
    Truthy(String),
    Falsy(String),
    Opaque(String),
    NegatedOpaque(String),
    All(Vec<usize>),
    Any(Vec<usize>),
}

impl CppGuardSet {
    pub fn new(nodes: Vec<CppGuardNode>, roots: Vec<usize>) -> Self {
        Self { nodes, roots }
    }

    pub fn valid(&self) -> bool {
        if !self.roots.iter().all(|root| *root < self.nodes.len()) {
            return false;
        }
        let mut references = vec![0usize; self.nodes.len()];
        for (index, node) in self.nodes.iter().enumerate() {
            let mut count_child = |child: usize| {
                if child >= index {
                    return false;
                }
                references[child] = references[child].saturating_add(1);
                true
            };
            let valid = match node {
                CppGuardNode::Boolean(root) => count_child(*root),
                CppGuardNode::All(children) | CppGuardNode::Any(children) => {
                    children.iter().copied().all(count_child)
                }
                _ => true,
            };
            if !valid {
                return false;
            }
        }
        for root in &self.roots {
            references[*root] = references[*root].saturating_add(1);
        }
        references.into_iter().all(|references| references == 1)
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn retained_bytes(&self) -> usize {
        let mut bytes = self.nodes.capacity() * std::mem::size_of::<CppGuardNode>()
            + self.roots.capacity() * std::mem::size_of::<usize>();
        for node in &self.nodes {
            match node {
                CppGuardNode::Defined(value)
                | CppGuardNode::Undefined(value)
                | CppGuardNode::Expression(value)
                | CppGuardNode::NegatedExpression(value)
                | CppGuardNode::Truthy(value)
                | CppGuardNode::Falsy(value)
                | CppGuardNode::Opaque(value)
                | CppGuardNode::NegatedOpaque(value) => bytes += value.capacity(),
                CppGuardNode::All(children) | CppGuardNode::Any(children) => {
                    bytes += children.capacity() * std::mem::size_of::<usize>();
                }
                CppGuardNode::Boolean(_) | CppGuardNode::Constant(_) => {}
            }
        }
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppComparableSlot {
    Shape(CppComparableParameter),
    Ellipsis,
    Unstructured,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppComparableParameter {
    nodes: Vec<CppComparableNode>,
    root: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppComparableNode {
    Named {
        name: StructuredTypeName,
        primitive: bool,
        konst: bool,
        volatil: bool,
    },
    Pointer {
        inner: usize,
        konst: bool,
        volatil: bool,
    },
    Reference {
        inner: usize,
    },
    Array {
        inner: usize,
    },
    Generic {
        base: usize,
        arguments: Vec<usize>,
    },
}

impl CppComparableParameter {
    pub fn new(nodes: Vec<CppComparableNode>, root: usize) -> Self {
        Self { nodes, root }
    }

    pub fn root(&self) -> usize {
        self.root
    }

    pub fn node(&self, index: usize) -> &CppComparableNode {
        &self.nodes[index]
    }

    pub fn nodes(&self) -> &[CppComparableNode] {
        &self.nodes
    }

    fn valid(&self) -> bool {
        self.root < self.nodes.len()
            && self.nodes.iter().all(|node| match node {
                CppComparableNode::Named { .. } => true,
                CppComparableNode::Pointer { inner, .. }
                | CppComparableNode::Reference { inner }
                | CppComparableNode::Array { inner } => *inner < self.nodes.len(),
                CppComparableNode::Generic { base, arguments } => {
                    *base < self.nodes.len()
                        && arguments
                            .iter()
                            .all(|argument| *argument < self.nodes.len())
                }
            })
    }

    /// Apply the [dcl.fct]/5 parameter-type adjustments, which hold at the
    /// parameter's top level only.
    pub fn adjust_parameter_top_level(&mut self) {
        let root = self.root;
        match &mut self.nodes[root] {
            CppComparableNode::Named { konst, volatil, .. }
            | CppComparableNode::Pointer { konst, volatil, .. } => {
                *konst = false;
                *volatil = false;
            }
            CppComparableNode::Array { inner } => {
                let inner = *inner;
                self.nodes[root] = CppComparableNode::Pointer {
                    inner,
                    konst: false,
                    volatil: false,
                };
            }
            CppComparableNode::Generic { base, .. } => {
                let base = *base;
                let CppComparableNode::Named { konst, volatil, .. } = &mut self.nodes[base] else {
                    unreachable!("a comparable generic's base is always a named leaf");
                };
                *konst = false;
                *volatil = false;
            }
            CppComparableNode::Reference { .. } => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppClassDeclarationStrength {
    Full,
    Forward,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppEnumOwnerKind {
    Scoped,
    Unscoped,
    NonEnum,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppDeclaredFieldTypeFact {
    pub type_text: String,
    pub indirection: i32,
    /// The member binds `type_text` through a pointer or a reference, so it
    /// holds no subobject of that type. An array of the type does hold
    /// subobjects, so it is not indirect.
    pub binds_indirectly: bool,
    pub template_arguments: Option<Vec<CppTemplateExpression>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CppStructuredAliasTarget {
    Builtin,
    Named {
        components: Vec<String>,
        global: bool,
        arguments: Option<Vec<CppTemplateExpression>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppMemberUsingFact {
    pub member: String,
    pub scope: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppBaseSpecifierFact {
    pub absolute: bool,
    pub components: Vec<String>,
    pub is_virtual: bool,
    pub access: CppAccessSpecifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppFileScopeAliasFact {
    pub name: String,
    pub target: String,
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppDeclarationSourceFact {
    pub declaration: SourceDeclarationId,
    pub occurrence_role: CppOccurrenceRole,
    pub conditional_family: Option<SourceOccurrenceId>,
    pub class_strength: CppClassDeclarationStrength,
    pub enum_kind: CppEnumOwnerKind,
    pub field_type: Option<CppDeclaredFieldTypeFact>,
    pub alias_target: Option<CppStructuredAliasTarget>,
    pub alias_target_text: Option<String>,
    pub adds_indirection: bool,
    pub names_function_type: bool,
    pub written_owner: Vec<String>,
    pub lexical_path: Vec<String>,
    pub dependency_type_names: Vec<String>,
    pub file_scope_alias: Option<CppFileScopeAliasFact>,
    pub trailing_qualifiers: String,
    pub member_usings: Vec<CppMemberUsingFact>,
    pub bases: Vec<CppBaseSpecifierFact>,
    pub callable_comparable_shapes: Option<Vec<CppComparableSlot>>,
    pub callable_identity_suffix: Option<String>,
    pub callable_is_constructor: bool,
    pub callable_is_deduction_guide: bool,
    pub callable_is_template: bool,
    pub guard_requirements: Option<CppGuardSet>,
    pub callable_guards: Option<CppGuardSet>,
    pub callable_activation: Option<usize>,
    /// All enclosing undecided conditional families have terminal else arms.
    /// Some(0) means no such family; a positive byte is the outermost family end.
    /// None means a non-exhaustive or unavailable context prevents relaxation.
    pub callable_guard_completion_byte: Option<usize>,
    pub exhaustive_conditional_family: Option<SourceOccurrenceId>,
    pub flattened_macro_namespace: Option<Vec<String>>,
    pub displaced_namespace_closing_brace: Option<SourceOccurrenceId>,
}

impl CppDeclarationSourceFact {
    pub fn new(declaration: SourceDeclarationId) -> Self {
        Self {
            declaration,
            occurrence_role: CppOccurrenceRole::Unknown,
            conditional_family: None,
            class_strength: CppClassDeclarationStrength::Unknown,
            enum_kind: CppEnumOwnerKind::NonEnum,
            field_type: None,
            alias_target: None,
            alias_target_text: None,
            adds_indirection: false,
            names_function_type: false,
            written_owner: Vec::new(),
            lexical_path: Vec::new(),
            dependency_type_names: Vec::new(),
            file_scope_alias: None,
            trailing_qualifiers: String::new(),
            member_usings: Vec::new(),
            bases: Vec::new(),
            callable_comparable_shapes: None,
            callable_identity_suffix: None,
            callable_is_constructor: false,
            callable_is_deduction_guide: false,
            callable_is_template: false,
            guard_requirements: None,
            callable_guards: None,
            callable_activation: None,
            callable_guard_completion_byte: None,
            exhaustive_conditional_family: None,
            flattened_macro_namespace: None,
            displaced_namespace_closing_brace: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppIncludeFact {
    pub declaration: SourceOccurrenceId,
    pub target: SourceOccurrenceId,
    pub path: String,
    pub quoted: bool,
}

/// One `namespace name = target;` definition, as written.
///
/// A namespace alias names no declaration of its own, so it is a source fact
/// of the file rather than a declaration property. The shared
/// namespace-binding resolver reads these rows for forward and inverse
/// lookup alike; it decides visibility from the occurrence's range (source
/// order), the lexical scope, and the guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CppNamespaceAliasFact {
    /// The `namespace_alias_definition` node.
    pub occurrence: SourceOccurrenceId,
    pub name: String,
    /// The target namespace path, outermost first, or `None` when the target
    /// has no structured path (a C++26 splice).
    pub target: Option<Vec<String>>,
    /// Whether the target is written with a leading `::`.
    pub target_global: bool,
    /// The named namespaces that enclose the definition, outermost first.
    pub namespace: Vec<String>,
    /// The block that encloses a block-scope alias.
    pub block: Option<SourceOccurrenceId>,
    /// The preprocessor requirements the definition stands under, or `None`
    /// when its guard environment cannot be represented.
    pub guards: Option<CppGuardSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CppSourceFacts {
    pub includes: Vec<CppIncludeFact>,
    pub declarations: Vec<CppDeclarationSourceFact>,
    pub using_namespaces: Vec<(SourceOccurrenceId, String)>,
    pub namespace_aliases: Vec<CppNamespaceAliasFact>,
    pub expressions: Vec<CppExpressionFact>,
    pub statement_facts: StatementFactRows,
}

impl CppSourceFacts {
    pub fn valid_links(&self, source: &super::source_facts::SourceFactRows) -> bool {
        let mut seen = crate::hash::HashSet::default();
        self.statement_facts.valid()
            && self.includes.iter().all(|include| {
                include.declaration.index() < source.occurrence_count()
                    && include.target.index() < source.occurrence_count()
            })
            && self.declarations.iter().all(|fact| {
                fact.declaration.index() < source.declaration_count()
                    && fact
                        .conditional_family
                        .is_none_or(|occurrence| occurrence.index() < source.occurrence_count())
                    && fact
                        .guard_requirements
                        .as_ref()
                        .is_none_or(CppGuardSet::valid)
                    && fact.callable_guards.as_ref().is_none_or(CppGuardSet::valid)
                    && fact
                        .exhaustive_conditional_family
                        .is_none_or(|occurrence| occurrence.index() < source.occurrence_count())
                    && fact
                        .displaced_namespace_closing_brace
                        .is_none_or(|occurrence| occurrence.index() < source.occurrence_count())
                    && fact
                        .callable_comparable_shapes
                        .as_ref()
                        .is_none_or(|shapes| {
                            shapes.iter().all(|shape| {
                                !matches!(
                                    shape,
                                    CppComparableSlot::Shape(parameter) if !parameter.valid()
                                )
                            })
                        })
                    && seen.insert(fact.declaration)
            })
            && self
                .using_namespaces
                .iter()
                .all(|(occurrence, _)| occurrence.index() < source.occurrence_count())
            && self.namespace_aliases.iter().all(|alias| {
                alias.occurrence.index() < source.occurrence_count()
                    && alias
                        .block
                        .is_none_or(|block| block.index() < source.occurrence_count())
                    && alias.guards.as_ref().is_none_or(CppGuardSet::valid)
            })
            && self
                .expressions
                .iter()
                .all(|fact| fact.occurrence.index() < source.occurrence_count())
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        let opt_str = |value: &Option<String>| {
            value
                .as_ref()
                .map_or(0, |text| allocation_size(text.capacity()))
        };
        let str_vec = |values: &[String], cap: usize| {
            allocation_size(cap.saturating_mul(std::mem::size_of::<String>())).saturating_add(
                values
                    .iter()
                    .map(|text| allocation_size(text.capacity()))
                    .fold(0usize, usize::saturating_add),
            )
        };
        let mut bytes = allocation_size(
            self.includes
                .capacity()
                .saturating_mul(std::mem::size_of::<CppIncludeFact>()),
        )
        .saturating_add(allocation_size(
            self.declarations
                .capacity()
                .saturating_mul(std::mem::size_of::<CppDeclarationSourceFact>()),
        ))
        .saturating_add(allocation_size(
            self.using_namespaces
                .capacity()
                .saturating_mul(std::mem::size_of::<(SourceOccurrenceId, String)>()),
        ))
        .saturating_add(allocation_size(
            self.expressions
                .capacity()
                .saturating_mul(std::mem::size_of::<CppExpressionFact>()),
        ))
        .saturating_add(self.statement_facts.estimated_retained_bytes());
        for fact in &self.expressions {
            bytes = bytes
                .saturating_add(opt_str(&fact.name))
                .saturating_add(opt_str(&fact.type_text))
                .saturating_add(opt_str(&fact.literal_text))
                .saturating_add(opt_str(&fact.completeness_reason));
        }
        for fact in &self.declarations {
            if let Some(alias) = &fact.file_scope_alias {
                bytes = bytes
                    .saturating_add(allocation_size(alias.name.capacity()))
                    .saturating_add(allocation_size(alias.target.capacity()))
                    .saturating_add(opt_str(&alias.namespace));
            }
            bytes = bytes
                .saturating_add(allocation_size(fact.trailing_qualifiers.capacity()))
                .saturating_add(opt_str(&fact.alias_target_text))
                .saturating_add(opt_str(&fact.callable_identity_suffix));
            for guards in [&fact.guard_requirements, &fact.callable_guards]
                .into_iter()
                .flatten()
            {
                bytes = bytes.saturating_add(guards.retained_bytes());
            }
            bytes = bytes
                .saturating_add(str_vec(&fact.written_owner, fact.written_owner.capacity()))
                .saturating_add(str_vec(&fact.lexical_path, fact.lexical_path.capacity()))
                .saturating_add(str_vec(
                    &fact.dependency_type_names,
                    fact.dependency_type_names.capacity(),
                ))
                .saturating_add(allocation_size(
                    fact.member_usings
                        .capacity()
                        .saturating_mul(std::mem::size_of::<CppMemberUsingFact>()),
                ))
                .saturating_add(allocation_size(
                    fact.bases
                        .capacity()
                        .saturating_mul(std::mem::size_of::<CppBaseSpecifierFact>()),
                ));
            for using in &fact.member_usings {
                bytes = bytes
                    .saturating_add(str_vec(&using.scope, using.scope.capacity()))
                    .saturating_add(allocation_size(using.member.capacity()));
            }
            for base in &fact.bases {
                bytes = bytes.saturating_add(str_vec(&base.components, base.components.capacity()));
            }
            if let Some(components) = &fact.flattened_macro_namespace {
                bytes = bytes.saturating_add(str_vec(components, components.capacity()));
            }
            if let Some(shapes) = &fact.callable_comparable_shapes {
                bytes = bytes.saturating_add(allocation_size(
                    shapes
                        .capacity()
                        .saturating_mul(std::mem::size_of::<CppComparableSlot>()),
                ));
                for shape in shapes {
                    let CppComparableSlot::Shape(parameter) = shape else {
                        continue;
                    };
                    bytes = bytes.saturating_add(allocation_size(
                        parameter
                            .nodes
                            .capacity()
                            .saturating_mul(std::mem::size_of::<CppComparableNode>()),
                    ));
                    for node in &parameter.nodes {
                        match node {
                            CppComparableNode::Named { name, .. } => {
                                bytes = bytes.saturating_add(name.estimated_retained_bytes());
                            }
                            CppComparableNode::Generic { arguments, .. } => {
                                bytes = bytes.saturating_add(allocation_size(
                                    arguments
                                        .capacity()
                                        .saturating_mul(std::mem::size_of::<usize>()),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
            if let Some(field) = &fact.field_type {
                bytes = bytes.saturating_add(allocation_size(field.type_text.capacity()));
                if let Some(arguments) = &field.template_arguments {
                    bytes = bytes.saturating_add(allocation_size(
                        arguments
                            .capacity()
                            .saturating_mul(std::mem::size_of::<CppTemplateExpression>()),
                    ));
                }
            }
            if let Some(CppStructuredAliasTarget::Named {
                components,
                arguments,
                ..
            }) = &fact.alias_target
            {
                bytes = bytes.saturating_add(str_vec(components, components.capacity()));
                if let Some(arguments) = arguments {
                    bytes = bytes.saturating_add(allocation_size(
                        arguments
                            .capacity()
                            .saturating_mul(std::mem::size_of::<CppTemplateExpression>()),
                    ));
                }
            }
            let field_arguments = fact
                .field_type
                .as_ref()
                .and_then(|field| field.template_arguments.as_deref())
                .unwrap_or_default();
            let alias_arguments = match &fact.alias_target {
                Some(CppStructuredAliasTarget::Named {
                    arguments: Some(arguments),
                    ..
                }) => arguments.as_slice(),
                _ => &[],
            };
            for expression in field_arguments.iter().chain(alias_arguments) {
                bytes = bytes.saturating_add(allocation_size(expression.text.capacity()));
                let mut stack = vec![&expression.term];
                while let Some(term) = stack.pop() {
                    match term {
                        super::model::CppTemplateTerm::Parameter(name) => {
                            bytes = bytes.saturating_add(allocation_size(name.capacity()));
                        }
                        super::model::CppTemplateTerm::Atom { kind, text } => {
                            bytes = bytes
                                .saturating_add(allocation_size(kind.capacity()))
                                .saturating_add(allocation_size(text.capacity()));
                        }
                        super::model::CppTemplateTerm::Node { kind, children } => {
                            bytes = bytes
                                .saturating_add(allocation_size(kind.capacity()))
                                .saturating_add(allocation_size(
                                    children.capacity().saturating_mul(std::mem::size_of::<
                                        super::model::CppTemplateTerm,
                                    >(
                                    )),
                                ));
                            stack.extend(children);
                        }
                    }
                }
            }
        }
        bytes = bytes.saturating_add(allocation_size(
            self.namespace_aliases
                .capacity()
                .saturating_mul(std::mem::size_of::<CppNamespaceAliasFact>()),
        ));
        for alias in &self.namespace_aliases {
            bytes = bytes
                .saturating_add(allocation_size(alias.name.capacity()))
                .saturating_add(
                    alias
                        .target
                        .as_ref()
                        .map_or(0, |target| str_vec(target, target.capacity())),
                )
                .saturating_add(str_vec(&alias.namespace, alias.namespace.capacity()))
                .saturating_add(alias.guards.as_ref().map_or(0, CppGuardSet::retained_bytes));
        }
        bytes = bytes.saturating_add(
            self.includes
                .iter()
                .map(|include| allocation_size(include.path.capacity()))
                .fold(0usize, usize::saturating_add),
        );
        bytes.saturating_add(
            self.using_namespaces
                .iter()
                .map(|(_, namespace)| allocation_size(namespace.capacity()))
                .fold(0usize, usize::saturating_add),
        )
    }
}

impl crate::retention_budget::RetainedBytes for CppDeclaredFieldTypeFact {
    fn retained_bytes(&self) -> usize {
        let Self {
            type_text,
            indirection: _,
            binds_indirectly: _,
            template_arguments,
        } = self;
        std::mem::size_of::<Self>() + heap(type_text) + heap(template_arguments)
    }
}

impl crate::retention_budget::RetainedBytes for CppStructuredAliasTarget {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Builtin => 0,
                Self::Named {
                    components,
                    global: _,
                    arguments,
                } => heap(components) + heap(arguments),
            }
    }
}

fn heap<T: crate::retention_budget::RetainedBytes>(value: &T) -> usize {
    value
        .retained_bytes()
        .saturating_sub(std::mem::size_of::<T>())
}

impl crate::retention_budget::RetainedBytes for CppComparableSlot {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Shape(parameter) => heap(parameter),
                Self::Ellipsis | Self::Unstructured => 0,
            }
    }
}
impl crate::retention_budget::RetainedBytes for CppComparableParameter {
    fn retained_bytes(&self) -> usize {
        let Self { nodes, root: _ } = self;
        std::mem::size_of::<Self>() + heap(nodes)
    }
}
impl crate::retention_budget::RetainedBytes for CppComparableNode {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Named {
                    name,
                    primitive: _,
                    konst: _,
                    volatil: _,
                } => heap(name),
                Self::Generic { base: _, arguments } => heap(arguments),
                Self::Pointer {
                    inner: _,
                    konst: _,
                    volatil: _,
                }
                | Self::Reference { inner: _ }
                | Self::Array { inner: _ } => 0,
            }
    }
}
