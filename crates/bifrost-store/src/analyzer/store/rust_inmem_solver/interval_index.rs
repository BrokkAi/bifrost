//! Ordered interval lookup for source extents.

use super::arena::ArenaBudget;

#[derive(Clone, Copy)]
struct Entry<T> {
    start: i64,
    end: i64,
    order: usize,
    value: T,
}

#[derive(Clone, Copy)]
struct Node {
    entry: usize,
    min_start: i64,
    left: Option<usize>,
    right: Option<usize>,
}

/// A start-partitioned priority search tree. Each node owns the greatest end
/// in its subtree; its balanced children partition the remaining start keys.
/// Covering results return in original input order, including duplicates.
pub(super) struct IntervalIndex<T> {
    entries: Vec<Entry<T>>,
    max_end: Vec<i64>,
    min_end: Vec<i64>,
    tree: Vec<Node>,
    root: Option<usize>,
}

impl<T: Copy> IntervalIndex<T> {
    pub(super) fn new(
        rows: impl IntoIterator<Item = (i64, i64, T)>,
        budget: &mut ArenaBudget,
    ) -> Self {
        let mut entries = Vec::new();
        for (order, (start, end, value)) in rows.into_iter().enumerate() {
            budget.ensure(2 * std::mem::size_of::<Entry<T>>());
            entries.push(Entry {
                start,
                end,
                order,
                value,
            });
        }
        entries.sort_unstable_by_key(|entry| (entry.start, entry.order));
        budget.ensure(entries.len().saturating_mul(2 * std::mem::size_of::<i64>()));
        let mut max_end = Vec::with_capacity(entries.len());
        let mut max = i64::MIN;
        for entry in &entries {
            max = max.max(entry.end);
            max_end.push(max);
        }
        let mut min_end = vec![i64::MAX; entries.len()];
        let mut min = i64::MAX;
        for (index, entry) in entries.iter().enumerate().rev() {
            min = min.min(entry.end);
            min_end[index] = min;
        }
        budget.ensure(
            entries
                .len()
                .saturating_mul(std::mem::size_of::<Node>() + std::mem::size_of::<usize>()),
        );
        let mut tree = Vec::with_capacity(entries.len());
        let mut indices: Vec<_> = (0..entries.len()).collect();
        let root = Self::build_tree(&entries, &mut indices, &mut tree);
        Self {
            entries,
            max_end,
            min_end,
            tree,
            root,
        }
    }

    // Each recursive level halves the remaining entries, so stack depth is
    // bounded by the bit width of usize. Input indices stay in start order.
    fn build_tree(
        entries: &[Entry<T>],
        indices: &mut [usize],
        tree: &mut Vec<Node>,
    ) -> Option<usize> {
        if indices.is_empty() {
            return None;
        }
        let min_start = entries[indices[0]].start;
        let highest = (0..indices.len())
            .max_by_key(|&i| entries[indices[i]].end)
            .unwrap();
        indices[..=highest].rotate_right(1);
        let (first, rest) = indices.split_first_mut().unwrap();
        let node = tree.len();
        tree.push(Node {
            entry: *first,
            min_start,
            left: None,
            right: None,
        });
        let (left, right) = rest.split_at_mut(rest.len() / 2);
        let left = Self::build_tree(entries, left, tree);
        let right = Self::build_tree(entries, right, tree);
        tree[node].left = left;
        tree[node].right = right;
        Some(node)
    }

    fn visit_covering(
        &self,
        node: Option<usize>,
        start: i64,
        end: i64,
        found: &mut Vec<(usize, T)>,
        budget: &mut ArenaBudget,
        visits: &mut usize,
    ) {
        let Some(node) = node else { return };
        *visits += 1;
        let node = self.tree[node];
        let entry = self.entries[node.entry];
        if node.min_start > start || entry.end < end {
            return;
        }
        if entry.start <= start {
            budget.ensure(2 * std::mem::size_of::<(usize, T)>());
            found.push((entry.order, entry.value));
        }
        self.visit_covering(node.left, start, end, found, budget, visits);
        self.visit_covering(node.right, start, end, found, budget, visits);
    }

    pub(super) fn any_covering(&self, start: i64, end: i64) -> bool {
        let upper = self.entries.partition_point(|entry| entry.start <= start);
        upper != 0 && self.max_end[upper - 1] >= end
    }

    pub(super) fn any_within(&self, start: i64, end: i64) -> bool {
        let lower = self.entries.partition_point(|entry| entry.start < start);
        self.min_end.get(lower).is_some_and(|&min| min <= end)
    }

    pub(super) fn covering(&self, start: i64, end: i64, budget: &mut ArenaBudget) -> Vec<T> {
        self.covering_counted(start, end, budget).0
    }

    fn covering_counted(&self, start: i64, end: i64, budget: &mut ArenaBudget) -> (Vec<T>, usize) {
        let mut found = Vec::new();
        let mut visits = 0;
        self.visit_covering(self.root, start, end, &mut found, budget, &mut visits);
        found.sort_unstable_by_key(|(order, _)| *order);
        budget.ensure(found.len().saturating_mul(std::mem::size_of::<T>()));
        (found.into_iter().map(|(_, value)| value).collect(), visits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn covering_preserves_input_order_with_overlaps_and_equal_extents() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut budget = ArenaBudget::new(&owner);
        let index =
            IntervalIndex::new([(5, 10, 1), (0, 20, 2), (5, 10, 3), (8, 9, 4)], &mut budget);
        assert_eq!(index.covering(6, 9, &mut budget), vec![1, 2, 3]);
        assert!(index.any_covering(6, 9));
        assert!(!index.any_covering(21, 22));
        assert!(index.any_within(4, 10));
        assert!(!index.any_within(11, 20));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: an enclosing interval must not make sibling queries scan every preceding scope"
    )]
    fn enclosing_interval_does_not_hide_expired_siblings() {
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut budget = ArenaBudget::new(&owner);
        let mut rows = vec![(0, 100_000, 0)];
        rows.extend((0..2048).map(|i| (2 * i + 1, 2 * i + 2, i + 1)));
        let index = IntervalIndex::new(rows, &mut budget);
        let (found, visits) = index.covering_counted(4095, 4096, &mut budget);
        assert_eq!(found, vec![0, 2048]);
        assert!(visits <= 64, "visited {visits} nodes for two matches");
    }

    #[test]
    fn randomized_covering_matches_brute_force_in_input_order() {
        let owner = RetentionBudget::for_test_capacity(32 * 1024 * 1024);
        let mut seed = 17_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 32) as i64
        };
        for _ in 0..100 {
            let mut budget = ArenaBudget::new(&owner);
            let rows: Vec<_> = (0..64)
                .map(|id| {
                    let start = next() % 50;
                    (start, start + next() % 30, id)
                })
                .collect();
            let index = IntervalIndex::new(rows.iter().copied(), &mut budget);
            for _ in 0..40 {
                let start = next() % 60;
                let end = start + next() % 10;
                let expected: Vec<_> = rows
                    .iter()
                    .filter(|&&(a, b, _)| a <= start && b >= end)
                    .map(|&(_, _, id)| id)
                    .collect();
                assert_eq!(index.covering(start, end, &mut budget), expected);
            }
        }
    }
}
