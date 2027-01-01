use std::collections::HashMap;
use std::ops::Range;

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::hash::map_of_vec_slot_bytes;

/// Visibility intervals for names bound in one file. Seal after recording
/// declarations and before querying use sites.
#[derive(Default)]
pub(crate) struct NameScopes(HashMap<Box<str>, Vec<Range<usize>>>);

impl NameScopes {
    pub(crate) fn record(&mut self, name: &str, scope: Range<usize>) {
        if let Some(scopes) = self.0.get_mut(name) {
            scopes.push(scope);
        } else {
            self.0.insert(name.into(), vec![scope]);
        }
    }

    /// Sort and merge overlapping intervals. Keep adjacent scopes separate
    /// so a range spanning two sibling declarations cannot match either.
    pub(crate) fn seal(&mut self) {
        for scopes in self.0.values_mut() {
            scopes.sort_unstable_by_key(|scope| scope.start);
            scopes.dedup_by(|next, prev| {
                if next.start >= prev.end {
                    return false;
                }
                prev.end = prev.end.max(next.end);
                true
            });
            debug_assert!(scopes.windows(2).all(|pair| pair[0].end <= pair[1].start));
        }
    }

    /// Whether a scope covers the entire nonempty use site. Overlapping
    /// AST scopes are nested, so their union is the outermost scope. A
    /// lookup thus matches exactly when some original scope contains the
    /// use, without scanning unrelated declarations of the same name.
    pub(crate) fn covers(&self, name: &str, range: Range<usize>) -> bool {
        let Some(scopes) = self.0.get(name) else {
            return false;
        };
        scopes
            .get(scopes.partition_point(|scope| scope.end <= range.start))
            .is_some_and(|scope| scope.start <= range.start && range.end <= scope.end)
    }

    /// Whether the file binds this name in any scope.
    pub(crate) fn binds(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Heap allocations only. The containing index counts its inline size.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.0
            .keys()
            .fold(map_of_vec_slot_bytes(&self.0), |bytes, name| {
                bytes.saturating_add(allocation_size(name.len()))
            })
    }
}
