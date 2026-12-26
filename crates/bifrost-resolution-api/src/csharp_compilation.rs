//! SQL-free C# compilation inputs and derived facts.
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

/// One selected configuration input, in path order.
#[derive(Debug)]
pub struct CSharpConfigurationInput {
    pub rel_path: String,
    /// `None` when the input exceeded a byte cap and was not read.
    pub source: CSharpConfigurationSource,
}

#[derive(Debug, Clone)]
pub enum CSharpConfigurationSource {
    Absent,
    Bytes(Box<[u8]>),
    Capped,
    /// The input could be neither read nor proven absent at the selected
    /// revision; the cause is the typed reason capture recorded.
    Unavailable(crate::workspace_inputs::UnavailableConfigurationCause),
}

impl CSharpConfigurationSource {
    pub fn as_deref(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
    pub fn is_some(&self) -> bool {
        matches!(self, Self::Bytes(_))
    }
    pub fn is_none(&self) -> bool {
        !self.is_some()
    }
    pub fn as_ref(&self) -> Option<&[u8]> {
        self.as_deref()
    }
}

/// The membership rules one configuration derives.
#[derive(Debug, Default)]
pub struct CSharpCompilationFacts {
    /// Ordered by project path; an implicit compilation (no project) is alone.
    pub compilations: Vec<CSharpCompilationFact>,
    /// Diagnostic summary of this derivation result's open items. Not persisted;
    /// readers decide membership from the indexed item rows.
    pub membership_complete: bool,
    pub gaps: Vec<CSharpCompilationGap>,
}

#[derive(Debug, Default, Clone)]
pub struct CSharpCompilationFact {
    /// Workspace-relative project path, `None` for the implicit compilation,
    /// which holds every selected source.
    pub project_path: Option<String>,
    /// Compile items in evaluation order, the SDK default glob among them.
    pub items: Vec<CSharpCompileItem>,
    /// Ordinals into the enclosing fact set's canonical gaps, never copied text.
    pub inventory_gap_indices: Vec<usize>,
    /// Project paths of proven ProjectReference targets, each the
    /// `project_path` of another fact in the same set.
    pub references: Vec<String>,
    /// Whether `references` are all of the project's direct references.
    pub references_complete: bool,
    /// Whether the project receives its references' references by the SDK
    /// default, so readers may walk its edges transitively.
    pub transitive_flow: bool,
    pub metadata: CSharpCompilationMetadata,
    pub symbols: CSharpSymbolEnvironment,
}

/// One selected compilation environment. Open environments deliberately list no symbols.
#[derive(Debug, Clone)]
pub struct CSharpSymbolEnvironment {
    pub configuration: String,
    pub target_framework: Option<String>,
    pub open_reason: Option<String>,
    pub symbols: Vec<(String, String)>,
    pub named_open: Vec<String>,
}

impl Default for CSharpSymbolEnvironment {
    fn default() -> Self {
        Self {
            configuration: "Debug".into(),
            target_framework: None,
            open_reason: Some("loose_files".into()),
            symbols: Vec::new(),
            named_open: Vec::new(),
        }
    }
}

impl CSharpSymbolEnvironment {
    pub fn digest(&self) -> [u8; 32] {
        debug_assert!(self.open_reason.is_none() || self.symbols.is_empty());
        let mut hash = CanonicalHasher::new(
            b"csharp-symbol-environment:derivation-v2:sdk-10.0.403-named-open-v2",
        );
        hash.field("configuration", self.configuration.as_bytes());
        hash.field(
            "framework",
            self.target_framework.as_deref().unwrap_or("").as_bytes(),
        );
        hash.field(
            "open_reason",
            self.open_reason.as_deref().unwrap_or("").as_bytes(),
        );
        for (symbol, source) in &self.symbols {
            hash.field(source, symbol.as_bytes());
        }
        for symbol in &self.named_open {
            hash.field("named_open", symbol.as_bytes());
        }
        hash.finish()
    }
}

/// Configuration facts read whole for one compilation, never retained as a workspace index.
pub use crate::store_csharp_api::CSharpCompilationMetadata;

/// SQL-readable positional [kind, segments, alias, origin] entry.
pub use crate::store_csharp_api::CSharpGlobalUsing;

#[derive(Debug, Clone)]
pub struct CSharpCompileItem {
    pub kind: CSharpCompileItemKind,
    /// A file, or for a tree the directory.
    pub rel_path: String,
    /// For a tree, directories it leaves out.
    pub excluded_trees: Vec<String>,
    pub gap_indices: Vec<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CSharpCompileItemKind {
    Include,
    /// Every C# source below `rel_path`, outside `excluded_trees`.
    IncludeTree,
    /// The SDK default Compile glob of a project directory: an
    /// [`Self::IncludeTree`] that also leaves out directories whose names
    /// start with `.` (`**/.*/**`), with the build output roots as
    /// `excluded_trees`.
    DefaultTree,
    Remove,
    Open,
    OpenTree,
}

impl CSharpCompileItemKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Include => "include",
            Self::IncludeTree => "include_tree",
            Self::DefaultTree => "default_tree",
            Self::Remove => "remove",
            Self::Open => "open",
            Self::OpenTree => "open_tree",
        }
    }
}

pub use crate::store_csharp_api::CSharpCompilationGap;

pub const PROJECT_FILE_CAP: &str = "project_file_cap";
pub const CONFIGURATION_FILE_CAP: &str = "configuration_file_cap";
pub const CONFIGURATION_TOTAL_BYTE_CAP: &str = "configuration_total_byte_cap";
pub const MEMBERSHIP_CAP_CODES: [&str; 3] = [
    PROJECT_FILE_CAP,
    CONFIGURATION_FILE_CAP,
    CONFIGURATION_TOTAL_BYTE_CAP,
];
pub fn is_membership_cap(code: &str) -> bool {
    MEMBERSHIP_CAP_CODES.contains(&code)
}
pub const IMPLICIT_SYMBOL_TABLE_VERSION: &[u8] = b"sdk-10.0.403-named-open-v2";
/// The storage language whose revisions publish compilation membership.
pub const STORAGE_LANGUAGE: &str = "csharp";
/// Hash selected configuration identities in unique, strictly increasing
/// SQLite BINARY rel_path order. blob_oid is lowercase hexadecimal OID text.
pub fn compilation_input_digest<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a str, bool)>,
) -> [u8; 32] {
    compilation_input_digest_with_unavailable(items, std::iter::empty())
}

/// [`compilation_input_digest`] plus the inputs that were unavailable, each
/// with its typed cause, in strictly increasing rel_path order. With no
/// unavailable input the digest is byte-identical to the plain one.
pub fn compilation_input_digest_with_unavailable<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a str, bool)>,
    unavailable: impl IntoIterator<
        Item = (
            &'a str,
            crate::workspace_inputs::UnavailableConfigurationCause,
        ),
    >,
) -> [u8; 32] {
    let mut hasher = CanonicalHasher::new(b"bifrost-csharp-compilation-inputs:v2");
    hasher.field("implicit_symbol_table", IMPLICIT_SYMBOL_TABLE_VERSION);
    let mut previous: Option<&str> = None;
    for (rel_path, blob_oid, present) in items {
        debug_assert!(previous.is_none_or(|previous| previous < rel_path));
        previous = Some(rel_path);
        hasher.field(rel_path, blob_oid.as_bytes());
        hasher.field("presence", &[u8::from(present)]);
    }
    let mut previous: Option<&str> = None;
    let mut first = true;
    for (rel_path, cause) in unavailable {
        debug_assert!(previous.is_none_or(|previous| previous < rel_path));
        previous = Some(rel_path);
        if first {
            hasher.field("unavailable", b"v1");
            first = false;
        }
        hasher.field(rel_path, cause.as_str().as_bytes());
    }
    hasher.finish()
}
