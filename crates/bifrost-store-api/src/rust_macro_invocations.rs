use brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest;

#[derive(Debug)]
pub struct RustMacroInvocation {
    pub relative_path: String,
    pub macro_name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub private_module_route: bool,
}

pub struct RustMacroInvocationsAnswer {
    pub digest: StableDigest,
    pub invocations: Vec<RustMacroInvocation>,
    /// The number of sites that the owner's selected publication states for this key.
    /// `None` is unavailable: the unit has no selected publication, the publication has no
    /// such key, or the key is the empty one. Unavailable is never a count of zero, and the
    /// caller keeps the obligation unanchored.
    pub occurrences: Option<u32>,
}
