use brokk_bifrost_core::gitblob::ParseVariant;
use git2::Oid;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSharpUndecidedScan {
    pub oid: Oid,
    pub variant: ParseVariant,
    pub chains: Vec<UndecidedChainRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndecidedChainRow {
    pub chain: u32,
    pub directive_start: u32,
    pub directive_end: u32,
    pub omitted_nonblank: bool,
    pub invalid_condition: bool,
    pub unknown_symbols: Vec<String>,
    pub open_reasons: Vec<String>,
    pub disagreeing_owners: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnseenBranchFile {
    pub rel_path: String,
    pub variant: [u8; 32],
    pub chains: Vec<UndecidedChainRow>,
}
