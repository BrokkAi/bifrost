//! Query-local, typed equality index. Indices retain input order within a key.
use super::*;
use std::hash::Hash;

pub(super) struct KeyedMatcher<K> {
    rows: HashMap<K, Vec<usize>>,
    reservation: MemoryReservation,
}

/// Keys report owned heap storage so an index cannot silently retain it for free.
pub(super) trait MatcherKey: Eq + Hash {
    fn heap_bytes(&self) -> usize;
}

impl MatcherKey for &str {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl MatcherKey for String {
    fn heap_bytes(&self) -> usize {
        self.capacity()
    }
}

impl<K: MatcherKey> KeyedMatcher<K> {
    pub(super) fn new(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            rows: HashMap::default(),
            reservation: MemoryReservation::new(budget),
        }
    }

    pub(super) fn insert(
        &mut self,
        key: K,
        index: usize,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), MemoryBudgetExceeded> {
        let mut bytes = std::mem::size_of::<usize>();
        if !self.rows.contains_key(&key) {
            bytes += std::mem::size_of::<(K, Vec<usize>)>() + key.heap_bytes();
        }
        reserve_query_bytes(seed_cache, &mut self.reservation, bytes)?;
        self.rows.entry(key).or_default().push(index);
        Ok(())
    }

    pub(super) fn probe(&self, key: &K) -> &[usize] {
        self.rows.get(key).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_to_many_preserves_input_order() {
        let mut matcher = KeyedMatcher::new(ExecutionMemoryBudget::unlimited());
        let mut cache = SeedMemo::default();
        for (index, key) in ["a", "b", "a", "a"].into_iter().enumerate() {
            matcher.insert(key, index, &mut cache).unwrap();
        }
        let mut pairs = Vec::new();
        for (left, key) in ["a", "missing", "a"].into_iter().enumerate() {
            pairs.extend(matcher.probe(&key).iter().map(|&right| (left, right)));
        }
        assert_eq!(pairs, [(0, 0), (0, 2), (0, 3), (2, 0), (2, 2), (2, 3)]);
    }
}
