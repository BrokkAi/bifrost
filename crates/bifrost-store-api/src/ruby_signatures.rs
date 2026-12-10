//! SQL-free contracts for persisted workspace RBS signature facts (#12967).
//!
//! One head per signature file blob and producer identity. The caller names
//! its producer identity; the store never derives it, so a lever file stays in
//! the language crate that owns the producer.

use crate::error::Result;
use git2::Oid;

/// A constant path an RBS type names, as written: `::Hash` is absolute,
/// `Hash` and `A::Hash` are relative to the declaring namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RbsTypeName {
    pub absolute: bool,
    pub segments: Box<[Box<str>]>,
}

/// A non-optional class type, `Name` or `Name[Args]`. `element` is the class
/// of a sole type argument that is itself a class type, which the typer uses
/// only for `Array[E]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RbsClassType {
    pub name: RbsTypeName,
    pub argument_count: u32,
    pub element: Option<RbsTypeName>,
}

/// One `def` member of a class or module declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RubySignatureMethod {
    /// The owner's constant path segments, outermost first.
    pub owner: Box<[Box<str>]>,
    pub member: Box<str>,
    pub is_singleton: bool,
    pub overload_count: u32,
    /// The required positionals before any optional, rest or trailing one.
    /// Zero unless there is exactly one overload.
    pub leading_required: u32,
    /// One entry per leading required positional; `None` where the declared
    /// type is not a plain class type. Empty unless there is exactly one
    /// overload.
    pub positionals: Box<[Option<RbsClassType>]>,
}

impl RubySignatureMethod {
    pub fn owner_name(&self) -> String {
        self.owner.join("::")
    }

    pub fn retained_bytes(&self) -> usize {
        let segments = |segments: &[Box<str>]| {
            std::mem::size_of_val(segments)
                + segments.iter().map(|segment| segment.len()).sum::<usize>()
        };
        segments(&self.owner)
            + self.member.len()
            + std::mem::size_of_val(&*self.positionals)
            + self
                .positionals
                .iter()
                .flatten()
                .map(|class| {
                    segments(&class.name.segments)
                        + class
                            .element
                            .as_ref()
                            .map_or(0, |element| segments(&element.segments))
                })
                .sum::<usize>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RubySignatureParseState {
    Complete,
    ParseError,
    OverLimit,
}

impl RubySignatureParseState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ParseError => "parse_error",
            Self::OverLimit => "over_limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RubySignatureFile {
    pub state: RubySignatureParseState,
    pub methods: Vec<RubySignatureMethod>,
    /// Every class or module constant the file declares, `::`-joined. A
    /// relative type name that one of these could name is not typed.
    pub types: Vec<Box<str>>,
}

impl RubySignatureFile {
    /// A file that contributes no methods or types.
    pub fn refused(state: RubySignatureParseState) -> Self {
        Self {
            state,
            methods: Vec::new(),
            types: Vec::new(),
        }
    }
}

/// Persisted signature heads. A head another producer wrote is invisible to
/// readers; garbage collection removes it with its blob.
pub trait RubySignatureStorage {
    /// Persist `file`, the facts of blob `oid`. A blob that already has a head
    /// for `producer` writes nothing.
    fn publish_ruby_signature_file(
        &self,
        producer: [u8; 32],
        oid: Oid,
        file: RubySignatureFile,
    ) -> Result<()>;

    /// The garbage-collection epoch at which every one of `blobs` had a head
    /// for `producer`, or `None` when one has none (never published, or
    /// collected), so its facts are unknown.
    fn ruby_signature_heads_present(
        &self,
        producer: [u8; 32],
        blobs: &[Oid],
    ) -> Result<Option<i64>>;

    /// The stored declarations of `member` of `owner` in each of `blobs`, one
    /// entry per blob in order, or `None` when garbage collection has deleted
    /// a head since `epoch`, when the heads were all present.
    fn ruby_signature_methods_named(
        &self,
        producer: [u8; 32],
        owner: &str,
        member: &str,
        blobs: &[Oid],
        epoch: i64,
    ) -> Result<Option<Vec<Vec<RubySignatureMethod>>>>;

    /// Which of `names` (`::`-joined constant paths) some of `blobs` declares,
    /// or `None` when garbage collection has deleted a head since `epoch`.
    fn ruby_signature_types_declared(
        &self,
        producer: [u8; 32],
        names: &[String],
        blobs: &[Oid],
        epoch: i64,
    ) -> Result<Option<Vec<String>>>;
}
