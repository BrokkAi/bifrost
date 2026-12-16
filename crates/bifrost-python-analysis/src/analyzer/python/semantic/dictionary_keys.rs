use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_python::structural::{
    PythonDictionaryKeyValue, python_dictionary_key_value, python_exact_dictionary_string_key,
};
use tree_sitter::Node;

use super::first_runtime_named_child;

pub(super) struct ExactString {
    pub(super) value: String,
    additions: Vec<usize>,
    bindings: Vec<usize>,
}

#[derive(Default)]
pub(super) struct StringBindings {
    names: HashMap<Box<str>, usize>,
    definitions: Vec<(usize, ExactString)>,
}

impl StringBindings {
    pub(super) fn insert(&mut self, name: &str, end: usize, value: ExactString) {
        self.names.insert(name.into(), self.definitions.len());
        self.definitions.push((end, value));
    }

    pub(super) fn read(&self, name: &str, at: usize) -> Option<(usize, &str)> {
        let &binding = self.names.get(name)?;
        let (end, value) = &self.definitions[binding];
        (*end <= at).then_some((binding, value.value.as_str()))
    }

    pub(super) fn record_additions(
        &self,
        key: &ExactString,
        visited_bindings: &mut HashSet<usize>,
        additions: &mut HashSet<usize>,
    ) {
        let mut pending = vec![key];
        while let Some(proof) = pending.pop() {
            additions.extend(proof.additions.iter().copied());
            for &binding in &proof.bindings {
                if visited_bindings.insert(binding) {
                    pending.push(&self.definitions[binding].1);
                }
            }
        }
    }
}

pub(super) fn is_exact_index_literal(key: Node<'_>, source: &str) -> bool {
    match python_dictionary_key_value(key, source) {
        Some(PythonDictionaryKeyValue::Integer {
            negative: false,
            magnitude,
        }) => magnitude.parse::<u128>().is_ok(),
        Some(PythonDictionaryKeyValue::Boolean(_)) => true,
        _ => false,
    }
}

pub(super) fn is_exact_dictionary_literal(key: Node<'_>, source: &str) -> bool {
    python_exact_dictionary_string_key(key, source).is_some() || is_exact_index_literal(key, source)
}

/// An exact builtin operand can still invoke a colliding resident key's
/// equality method. Begin the local proof only with supported builtin keys.
pub(super) fn has_only_builtin_literal_keys(dictionary: Node<'_>, source: &str) -> bool {
    let mut cursor = dictionary.walk();
    dictionary
        .named_children(&mut cursor)
        .filter(|entry| !entry.is_extra())
        .enumerate()
        .all(|(index, entry)| {
            if index >= 128 {
                return false;
            }
            let Some(key) = entry.child_by_field_name("key") else {
                return false;
            };
            if key.end_byte() - key.start_byte() > 4096 {
                return false;
            }
            is_exact_dictionary_literal(key, source)
        })
}

/// Prove a singleton string value and the additions whose two operands are
/// exact builtin strings. A string on the left alone is insufficient because
/// the right operand can implement reflected addition.
pub(super) fn exact_string<'tree, 'value>(
    root: Node<'tree>,
    source: &str,
    mut binding: impl FnMut(Node<'tree>) -> Option<(usize, &'value str)>,
) -> Option<ExactString> {
    enum Step<'tree> {
        Expression(Node<'tree>),
        Add(usize),
    }

    const MAX_STEPS: usize = 128;
    const MAX_BYTES: usize = 4096;
    let mut pending = vec![Step::Expression(root)];
    let mut values = Vec::<String>::new();
    let mut additions = Vec::new();
    let mut bindings = Vec::new();
    for _ in 0..MAX_STEPS {
        match pending.pop() {
            None => {
                assert_eq!(values.len(), 1);
                return Some(ExactString {
                    value: values.pop().expect("one evaluated string"),
                    additions,
                    bindings,
                });
            }
            Some(Step::Add(node)) => {
                let right = values.pop().expect("evaluated right operand");
                let left = values.last_mut().expect("evaluated left operand");
                if left.len() + right.len() > MAX_BYTES {
                    return None;
                }
                left.push_str(&right);
                additions.push(node);
            }
            Some(Step::Expression(node)) => {
                if node.has_error() || node.end_byte() - node.start_byte() > MAX_BYTES {
                    return None;
                }
                match node.kind() {
                    "parenthesized_expression" => {
                        pending.push(Step::Expression(first_runtime_named_child(node)?));
                    }
                    "binary_operator" if node.child_by_field_name("operator")?.kind() == "+" => {
                        pending.push(Step::Add(node.id()));
                        pending.push(Step::Expression(node.child_by_field_name("right")?));
                        pending.push(Step::Expression(node.child_by_field_name("left")?));
                    }
                    "identifier" => {
                        let (definition, value) = binding(node)?;
                        bindings.push(definition);
                        values.push(value.into());
                    }
                    "string" => {
                        values.push(python_exact_dictionary_string_key(node, source)?.into())
                    }
                    _ => return None,
                }
            }
        }
    }
    None
}
