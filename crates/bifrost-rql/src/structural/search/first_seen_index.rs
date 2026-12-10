//! First-seen positions in an externally owned, append-only vector.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub(super) struct FirstSeenIndex {
    positions: HashMap<u64, Vec<usize>>,
    indexed: usize,
}

pub(super) fn identity_hash<T: Hash + ?Sized>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl FirstSeenIndex {
    pub(super) fn find<T>(
        &mut self,
        values: &[T],
        needle: &T,
        hash: impl Fn(&T) -> u64,
        equal: impl Fn(&T, &T) -> bool,
    ) -> Option<usize> {
        if values.len() < self.indexed {
            self.positions.clear();
            self.indexed = 0;
        }
        for (position, value) in values.iter().enumerate().skip(self.indexed) {
            self.positions
                .entry(hash(value))
                .or_default()
                .push(position);
        }
        self.indexed = values.len();
        self.positions
            .get(&hash(needle))?
            .iter()
            .copied()
            .find(|&position| equal(&values[position], needle))
    }
}
