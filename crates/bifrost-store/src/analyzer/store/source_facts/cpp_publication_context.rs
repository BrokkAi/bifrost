//! Declaration-time guard and namespace context, and the guard-set value form
//! shared by the declaration arena and the namespace-alias arena entries.

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;

use crate::analyzer::store::source_facts::arena_json::{
    Value, index, list, optional, tag, text, tuple, uint32,
};
use brokk_bifrost_core::analyzer::cpp_facts::*;
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;

fn node_parts(node: &CppGuardNode) -> (u8, Option<&str>, Option<bool>, &[usize]) {
    match node {
        CppGuardNode::Defined(text) => (0, Some(text), None, &[]),
        CppGuardNode::Undefined(text) => (1, Some(text), None, &[]),
        CppGuardNode::Boolean(child) => (2, None, None, std::slice::from_ref(child)),
        CppGuardNode::Expression(text) => (3, Some(text), None, &[]),
        CppGuardNode::NegatedExpression(text) => (4, Some(text), None, &[]),
        CppGuardNode::Constant(value) => (5, None, Some(*value), &[]),
        CppGuardNode::Truthy(text) => (6, Some(text), None, &[]),
        CppGuardNode::Falsy(text) => (7, Some(text), None, &[]),
        CppGuardNode::Opaque(text) => (8, Some(text), None, &[]),
        CppGuardNode::NegatedOpaque(text) => (9, Some(text), None, &[]),
        CppGuardNode::All(children) => (10, None, None, children),
        CppGuardNode::Any(children) => (11, None, None, children),
    }
}

fn guard_node(
    kind: u8,
    text: Option<String>,
    constant: Option<bool>,
    mut children: Vec<usize>,
) -> Result<CppGuardNode> {
    if text.is_some() != matches!(kind, 0 | 1 | 3 | 4 | 6 | 7 | 8 | 9)
        || constant.is_some() != (kind == 5)
        || (!matches!(kind, 2 | 10 | 11) && !children.is_empty())
    {
        return Err(StoreError::corrupt("invalid C++ guard node payload"));
    }
    Ok(match (kind, text, constant) {
        (0, Some(text), _) => CppGuardNode::Defined(text),
        (1, Some(text), _) => CppGuardNode::Undefined(text),
        (2, _, _) => {
            if children.len() != 1 {
                return Err(StoreError::corrupt("invalid C++ Boolean guard child"));
            }
            CppGuardNode::Boolean(children.pop().expect("one child checked above"))
        }
        (3, Some(text), _) => CppGuardNode::Expression(text),
        (4, Some(text), _) => CppGuardNode::NegatedExpression(text),
        (5, _, Some(constant)) => CppGuardNode::Constant(constant),
        (6, Some(text), _) => CppGuardNode::Truthy(text),
        (7, Some(text), _) => CppGuardNode::Falsy(text),
        (8, Some(text), _) => CppGuardNode::Opaque(text),
        (9, Some(text), _) => CppGuardNode::NegatedOpaque(text),
        (10, _, _) => CppGuardNode::All(children),
        (11, _, _) => CppGuardNode::Any(children),
        _ => return Err(StoreError::corrupt("invalid C++ guard node kind")),
    })
}

/// The positional value form of a guard set: `[roots, nodes]`, each node
/// `[kind, payload]` with the guard-node kind codes of `node_parts`. The
/// payload is the guard text (a string), the constant (a boolean) or the child
/// node indices (an array). Children precede their parent, as `valid` requires.
pub(crate) fn guard_set_value(set: &CppGuardSet) -> Value {
    assert!(set.valid(), "invalid primary C++ guard arena");
    let nodes = set
        .nodes
        .iter()
        .map(|node| {
            let (kind, text, constant, children) = node_parts(node);
            let payload = match (text, constant) {
                (Some(text), _) => Value::from(text),
                (None, Some(constant)) => Value::from(constant),
                (None, None) => Value::from(children),
            };
            Value::from(vec![Value::from(kind), payload])
        })
        .collect::<Vec<_>>();
    Value::from(vec![Value::from(set.roots.clone()), Value::from(nodes)])
}

pub(crate) fn guard_set_from_value(value: &Value) -> Result<CppGuardSet> {
    let [roots, nodes] = tuple::<2>(value, "C++ guard set")?;
    let roots = list(roots, "C++ guard roots", |root| {
        index(root, "C++ guard root")
    })?;
    let nodes = list(nodes, "C++ guard nodes", |node| {
        let [kind, payload] = tuple::<2>(node, "C++ guard node")?;
        let kind = tag(kind, "C++ guard node kind")?;
        match payload {
            Value::String(text) => guard_node(kind, Some(text.clone()), None, Vec::new()),
            Value::Bool(constant) => guard_node(kind, None, Some(*constant), Vec::new()),
            Value::Array(_) => guard_node(
                kind,
                None,
                None,
                list(payload, "C++ guard node children", |child| {
                    index(child, "C++ guard node child")
                })?,
            ),
            other => Err(StoreError::corrupt(format!(
                "invalid C++ guard node payload {other}"
            ))),
        }
    })?;
    let set = CppGuardSet::new(nodes, roots);
    if !set.valid() {
        return Err(StoreError::corrupt("invalid C++ guard set"));
    }
    Ok(set)
}

/// The bytes the accounting charges one guard set: its node texts.
pub(crate) fn guard_set_bytes(set: &CppGuardSet) -> usize {
    set.nodes
        .iter()
        .map(|node| node_parts(node).1.map_or(0, str::len))
        .fold(0, usize::saturating_add)
}

pub(crate) fn cost(facts: &CppSourceFacts) -> (usize, usize) {
    let mut rows = facts.declarations.len();
    let mut bytes = 0usize;
    for fact in &facts.declarations {
        if let Some(alias) = &fact.file_scope_alias {
            bytes = bytes
                .saturating_add(alias.name.len())
                .saturating_add(alias.target.len())
                .saturating_add(alias.namespace.as_ref().map_or(0, String::len));
        }
        if let Some(namespace) = &fact.flattened_macro_namespace {
            rows = rows.saturating_add(namespace.len());
            bytes = bytes.saturating_add(namespace.iter().map(String::len).sum::<usize>());
        }
        for set in [&fact.guard_requirements, &fact.callable_guards]
            .into_iter()
            .flatten()
        {
            rows = rows
                .saturating_add(1)
                .saturating_add(set.nodes.len())
                .saturating_add(set.roots.len());
            for node in &set.nodes {
                rows = rows.saturating_add(node_parts(node).3.len());
            }
            bytes = bytes.saturating_add(guard_set_bytes(set));
        }
    }
    (rows, bytes)
}

/// The positional context of one declaration:
/// `[callable_activation, exhaustive_family, displaced_closing_brace,
///   flattened_namespace, file_alias, callable_guard_completion_byte,
///   guard_requirements, callable_guards]`.
/// `flattened_namespace` is null or an array of components, `file_alias` is
/// null or `[name, target, namespace_or_null]`, and each guard set is null or
/// the `guard_set_value` form. Null and an empty array differ: a flattened
/// namespace with no components is present.
pub(crate) fn encode_context(fact: &CppDeclarationSourceFact) -> Value {
    Value::Array(vec![
        Value::from(fact.callable_activation),
        Value::from(fact.exhaustive_conditional_family.map(|id| id.get())),
        Value::from(fact.displaced_namespace_closing_brace.map(|id| id.get())),
        Value::from(fact.flattened_macro_namespace.clone()),
        fact.file_scope_alias.as_ref().map_or(Value::Null, |alias| {
            Value::Array(vec![
                Value::from(alias.name.clone()),
                Value::from(alias.target.clone()),
                Value::from(alias.namespace.clone()),
            ])
        }),
        Value::from(fact.callable_guard_completion_byte),
        fact.guard_requirements
            .as_ref()
            .map_or(Value::Null, guard_set_value),
        fact.callable_guards
            .as_ref()
            .map_or(Value::Null, guard_set_value),
    ])
}

/// An array of strings, each of which may be empty.
pub(crate) fn strings(value: &Value, label: &str) -> Result<Vec<String>> {
    list(value, label, |component| {
        text(component, label).map(str::to_owned)
    })
}

/// The decoded form of `encode_context`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DeclarationContext {
    callable_activation: Option<usize>,
    exhaustive_conditional_family: Option<SourceOccurrenceId>,
    displaced_namespace_closing_brace: Option<SourceOccurrenceId>,
    flattened_macro_namespace: Option<Vec<String>>,
    file_scope_alias: Option<CppFileScopeAliasFact>,
    callable_guard_completion_byte: Option<usize>,
    guard_requirements: Option<CppGuardSet>,
    callable_guards: Option<CppGuardSet>,
}

impl DeclarationContext {
    /// Occurrence links are checked by `CppSourceFacts::valid_links` once every
    /// declaration is hydrated.
    pub(crate) fn decode(value: &Value) -> Result<Self> {
        let [
            activation,
            family,
            brace,
            flattened,
            alias,
            completion,
            requirements,
            callable_guards,
        ] = tuple::<8>(value, "C++ declaration context")?;
        Ok(Self {
            callable_activation: optional(activation, |value| {
                index(value, "C++ callable activation")
            })?,
            exhaustive_conditional_family: optional(family, |value| {
                uint32(value, "C++ exhaustive conditional family")
            })?
            .map(SourceOccurrenceId::new),
            displaced_namespace_closing_brace: optional(brace, |value| {
                uint32(value, "C++ displaced namespace closing brace")
            })?
            .map(SourceOccurrenceId::new),
            flattened_macro_namespace: optional(flattened, |value| {
                strings(value, "C++ flattened macro namespace")
            })?,
            file_scope_alias: optional(alias, |value| {
                let [name, target, namespace] = tuple::<3>(value, "C++ file-scope alias")?;
                Ok(CppFileScopeAliasFact {
                    name: text(name, "C++ file-scope alias name")?.to_owned(),
                    target: text(target, "C++ file-scope alias target")?.to_owned(),
                    namespace: optional(namespace, |value| {
                        text(value, "C++ file-scope alias namespace").map(str::to_owned)
                    })?,
                })
            })?,
            callable_guard_completion_byte: optional(completion, |value| {
                index(value, "C++ callable guard completion byte")
            })?,
            guard_requirements: optional(requirements, guard_set_from_value)?,
            callable_guards: optional(callable_guards, guard_set_from_value)?,
        })
    }

    pub(crate) fn install(self, fact: &mut CppDeclarationSourceFact) {
        fact.callable_activation = self.callable_activation;
        fact.exhaustive_conditional_family = self.exhaustive_conditional_family;
        fact.displaced_namespace_closing_brace = self.displaced_namespace_closing_brace;
        fact.flattened_macro_namespace = self.flattened_macro_namespace;
        fact.file_scope_alias = self.file_scope_alias;
        fact.callable_guard_completion_byte = self.callable_guard_completion_byte;
        fact.guard_requirements = self.guard_requirements;
        fact.callable_guards = self.callable_guards;
    }
}
