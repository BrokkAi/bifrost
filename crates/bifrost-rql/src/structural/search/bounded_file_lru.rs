//! Eight-file window for per-request syntax and environment products.
//!
//! A `Vec` is enough at this capacity: promotion and eviction are linear in
//! at most sixteen entries, and the helper takes no extra crate.

pub(super) const FILE_WINDOW_LRU_CAPACITY: usize = 8;

/// Most-recently used entry is last. The front is the eviction victim.
pub(super) struct BoundedFileLru<K, V> {
    entries: Vec<(K, V)>,
    capacity: usize,
}

impl<K, V> Default for BoundedFileLru<K, V> {
    fn default() -> Self {
        Self::with_capacity(FILE_WINDOW_LRU_CAPACITY)
    }
}

impl<K, V> BoundedFileLru<K, V> {
    // The window surface is part of the file-cache contract. Several
    // observers are exercised from tests; production hits use get/insert.
    pub(super) fn with_capacity(cap: usize) -> Self {
        assert!(cap > 0, "a file-window LRU needs a positive capacity");
        Self {
            entries: Vec::with_capacity(cap),
            capacity: cap,
        }
    }

    #[allow(dead_code)]
    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    #[allow(dead_code)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[allow(dead_code)]
    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(super) fn contains_key(&self, key: &K) -> bool
    where
        K: Eq,
    {
        self.entries.iter().any(|(candidate, _)| candidate == key)
    }

    #[allow(dead_code)]
    pub(super) fn peek(&self, key: &K) -> Option<&V>
    where
        K: Eq,
    {
        self.entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
    }

    /// Return the value and promote it to most-recently used.
    pub(super) fn get(&mut self, key: &K) -> Option<&V>
    where
        K: Eq,
    {
        let position = self
            .entries
            .iter()
            .position(|(candidate, _)| candidate == key)?;
        if position + 1 != self.entries.len() {
            let entry = self.entries.remove(position);
            self.entries.push(entry);
        }
        Some(&self.entries.last().expect("promoted entry").1)
    }

    /// The value for `key`, promoted, added empty when the window lacks it.
    pub(super) fn get_or_insert_default(&mut self, key: &K) -> &mut V
    where
        K: Clone + Eq,
        V: Default,
    {
        if self.get(key).is_none() {
            self.insert(key.clone(), V::default());
        }
        &mut self
            .entries
            .last_mut()
            .expect("the key was just promoted")
            .1
    }

    /// Update an existing key in place (no eviction) or push it as most-recently
    /// used. When that grows the window past its capacity, return the evicted
    /// least-recently used entry.
    pub(super) fn insert(&mut self, key: K, value: V) -> Option<(K, V)>
    where
        K: Eq,
    {
        if let Some(position) = self
            .entries
            .iter()
            .position(|(candidate, _)| candidate == &key)
        {
            self.entries.remove(position);
            self.entries.push((key, value));
            return None;
        }
        self.entries.push((key, value));
        if self.entries.len() > self.capacity {
            Some(self.entries.remove(0))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_promotes_hits_and_updates_in_place() {
        let mut window = BoundedFileLru::with_capacity(2);
        assert_eq!(window.capacity(), 2);
        assert!(window.is_empty());
        assert!(window.insert(1, "a").is_none());
        assert!(window.insert(2, "b").is_none());
        assert_eq!(window.len(), 2);
        assert_eq!(window.peek(&1), Some(&"a"));
        assert!(window.contains_key(&2));
        assert_eq!(window.get(&1), Some(&"a"));
        assert_eq!(
            window.insert(3, "c"),
            Some((2, "b")),
            "the untouched entry is the victim after promoting 1"
        );
        assert!(!window.contains_key(&2));
        assert_eq!(window.get(&1), Some(&"a"));
        assert_eq!(window.get(&3), Some(&"c"));
        assert!(window.insert(1, "A").is_none(), "an update does not evict");
        assert_eq!(window.len(), 2);
        assert_eq!(window.peek(&1), Some(&"A"));
        assert_eq!(window.insert(4, "d"), Some((3, "c")));
        window.clear();
        assert!(window.is_empty());
        assert_eq!(window.capacity(), 2);
        assert_eq!(
            BoundedFileLru::<u8, u8>::default().capacity(),
            FILE_WINDOW_LRU_CAPACITY
        );
    }
}
