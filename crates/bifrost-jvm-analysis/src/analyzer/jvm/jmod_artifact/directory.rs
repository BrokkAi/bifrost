//! Advertised class locations across the selected, already verified JMODs.
//!
//! The caller validates paths and bounds the archive walks. This index stores
//! coordinates only: a location becomes evidence only after the caller reads
//! and certifies the selected class bytes.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) module_index: usize,
    pub(super) archive_index: usize,
    pub(super) path: String,
    pub(super) exported: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Lookup<'a> {
    Missing,
    Unique(&'a Entry),
    Duplicate,
}

#[derive(Default)]
pub(super) struct JmodDirectory {
    entries: BTreeMap<String, Vec<Entry>>,
    duplicates: bool,
}

impl JmodDirectory {
    /// Insert a class path already validated by `jmod_class_entry`.
    pub(super) fn insert(
        &mut self,
        module_index: usize,
        archive_index: usize,
        full_entry: String,
        exported: bool,
    ) {
        let entries = self.entries.entry(full_entry.clone()).or_default();
        self.duplicates |= !entries.is_empty();
        let entry = Entry {
            module_index,
            archive_index,
            path: full_entry,
            exported,
        };
        let position = entries.partition_point(|existing| {
            (existing.module_index, existing.archive_index) <= (module_index, archive_index)
        });
        entries.insert(position, entry);
    }

    /// Group exported locations once, retaining path and coordinate order
    /// within each module. These are references to coordinates, not class bytes.
    pub(super) fn roots_by_module(&self, module_count: usize) -> Vec<Vec<&Entry>> {
        let mut roots = vec![Vec::new(); module_count];
        for entry in self
            .entries
            .values()
            .flatten()
            .filter(|entry| entry.exported)
        {
            roots[entry.module_index].push(entry);
        }
        roots
    }

    /// Find the advertised class path for a raw JVM binary name.
    pub(super) fn lookup(&self, raw_binary_name: &str) -> Lookup<'_> {
        let path = format!("classes/{raw_binary_name}.class");
        match self.entries.get(&path).map(Vec::as_slice) {
            None | Some([]) => Lookup::Missing,
            Some([entry]) => Lookup::Unique(entry),
            Some(_) => Lookup::Duplicate,
        }
    }

    /// Any duplicate can conceal a competing declaration anywhere in the set.
    pub(super) fn has_duplicates(&self) -> bool {
        self.duplicates
    }
}

#[cfg(test)]
mod tests {
    use super::{JmodDirectory, Lookup};

    #[test]
    fn global_lookup_and_roots_keep_coordinates_without_class_bytes() {
        let mut directory = JmodDirectory::default();
        directory.insert(1, 8, "classes/z/Hidden.class".into(), false);
        directory.insert(1, 3, "classes/z/Public.class".into(), true);
        directory.insert(0, 7, "classes/a/Public.class".into(), true);
        let roots = directory.roots_by_module(3);
        assert_eq!(roots[0][0].path, "classes/a/Public.class");
        assert_eq!(roots[1][0].path, "classes/z/Public.class");
        assert!(roots[2].is_empty());
        let Lookup::Unique(hidden) = directory.lookup("z/Hidden") else {
            panic!("unexported ancestors must be discoverable");
        };
        assert_eq!((hidden.module_index, hidden.archive_index), (1, 8));
        assert_eq!(directory.lookup("absent/Type"), Lookup::Missing);
        assert!(!directory.has_duplicates());
    }

    #[test]
    fn duplicates_are_global_and_roots_are_deterministic() {
        let mut directory = JmodDirectory::default();
        directory.insert(2, 4, "classes/p/A.class".into(), true);
        directory.insert(0, 9, "classes/p/A.class".into(), false);
        directory.insert(2, 5, "classes/p/A.class".into(), true);
        assert_eq!(directory.lookup("p/A"), Lookup::Duplicate);
        assert!(directory.has_duplicates());
        assert_eq!(
            directory.roots_by_module(3)[2]
                .iter()
                .map(|e| e.archive_index)
                .collect::<Vec<_>>(),
            [4, 5]
        );
    }
    #[test]
    fn grouping_multiple_modules_preserves_path_order_and_global_ambiguity() {
        let mut directory = JmodDirectory::default();
        directory.insert(1, 0, "classes/z/Z.class".into(), true);
        directory.insert(0, 1, "classes/z/Z.class".into(), true);
        directory.insert(1, 2, "classes/a/A.class".into(), true);
        directory.insert(0, 3, "classes/a/Hidden.class".into(), false);
        directory.insert(0, 4, "classes/b/B.class".into(), true);
        let roots = directory.roots_by_module(3);
        let paths = |module: usize| {
            roots[module]
                .iter()
                .map(|entry| entry.path.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(0), ["classes/b/B.class", "classes/z/Z.class"]);
        assert_eq!(paths(1), ["classes/a/A.class", "classes/z/Z.class"]);
        assert!(roots[2].is_empty());
        assert_eq!(directory.lookup("z/Z"), Lookup::Duplicate);
        assert!(matches!(directory.lookup("a/Hidden"), Lookup::Unique(_)));
        assert!(directory.has_duplicates());
    }
}
