/// Whether the retained selectors describe the entire path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessPathTail {
    Exact,
    /// One or more unknown or omitted selectors remain.
    Summary,
}
