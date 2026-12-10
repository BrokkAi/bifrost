use brokk_bifrost_analysis::analyzer::{ProjectFile, Range};
use brokk_bifrost_core::hash::{HashMap, HashSet};
#[derive(Debug, Default)]
pub struct ReachedSinkSites {
    #[doc(hidden)]
    pub files: Vec<ProjectFile>,
    #[doc(hidden)]
    pub ranges: HashMap<ProjectFile, HashSet<(usize, usize)>>,
    #[doc(hidden)]
    pub retained_bytes: usize,
}

impl ReachedSinkSites {
    pub fn is_empty(&self) -> bool {
        self.ranges.values().all(HashSet::is_empty)
    }
    pub fn len(&self) -> usize {
        self.ranges.values().map(HashSet::len).sum()
    }
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
    pub fn files(&self) -> &[ProjectFile] {
        &self.files
    }
    pub fn contains_range(&self, file: &ProjectFile, range: Range) -> bool {
        self.ranges
            .get(file)
            .is_some_and(|ranges| ranges.contains(&(range.start_byte, range.end_byte)))
    }
}
