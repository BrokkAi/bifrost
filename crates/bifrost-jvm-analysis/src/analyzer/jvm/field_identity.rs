//! Shared field declaration identity for JVM language lowerers.

use std::hash::Hash;

use brokk_bifrost_analysis::analyzer::semantic::{SemanticLocator, SourceAnchor};
use brokk_bifrost_core::hash::HashMap;

pub(crate) struct UniqueDeclarations<K, V>(HashMap<K, Option<V>>);

impl<K, V> Default for UniqueDeclarations<K, V> {
    fn default() -> Self {
        Self(HashMap::default())
    }
}

impl<K: Eq + Hash, V> UniqueDeclarations<K, V> {
    pub(crate) fn insert(&mut self, key: K, value: V) {
        use std::collections::hash_map::Entry;
        match self.0.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(Some(value));
            }
            Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.0.get(key).and_then(Option::as_ref)
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.0.contains_key(key)
    }
}

/// The caller must prove the declaration belongs to the receiver's owner and
/// supply its anchor only when it is in the same file.
pub(crate) fn field_member_locator(
    procedure: &SemanticLocator,
    occurrence: SourceAnchor,
    declaration: Option<SourceAnchor>,
) -> (SemanticLocator, bool) {
    (
        procedure.memory_location_at(declaration.unwrap_or(occurrence)),
        declaration.is_some(),
    )
}
