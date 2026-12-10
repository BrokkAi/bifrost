//! Validated match and assertion finding anchors.

use crate::{
    FindingIdentityStability, OpaqueFindingKey, RetainedSize, StableSemanticIdentity,
    retained_extra, retained_size_with_extra, retained_size_with_extras,
};
use brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchResultDomain {
    StructuralMatch,
    Directive,
    Declaration,
    ReferenceSite,
    CallSite,
    ExpressionSite,
    JsxAttributeValue,
    FieldWriteValue,
    Occurrence,
    LexicalScope,
    Binding,
    ResolutionCandidate,
    GenerationSite,
    Export,
    DeclarationState,
    ReferenceEdge,
    QualifiedPath,
    PathSegment,
    ConfigurationFact,
    CrossDomain,
    DependencyEvidence,
    File,
}

impl MatchResultDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StructuralMatch => "structural_match",
            Self::Directive => "directive",
            Self::Declaration => "declaration",
            Self::ReferenceSite => "reference_site",
            Self::CallSite => "call_site",
            Self::ExpressionSite => "expression_site",
            Self::JsxAttributeValue => "jsx_attribute_value",
            Self::FieldWriteValue => "field_write_value",
            Self::Occurrence => "occurrence",
            Self::LexicalScope => "lexical_scope",
            Self::Binding => "binding",
            Self::ResolutionCandidate => "resolution_candidate",
            Self::GenerationSite => "generation_site",
            Self::Export => "export",
            Self::DeclarationState => "declaration_state",
            Self::ReferenceEdge => "reference_edge",
            Self::QualifiedPath => "qualified_path",
            Self::PathSegment => "path_segment",
            Self::DependencyEvidence => "dependency_evidence",
            Self::ConfigurationFact => "configuration_fact",
            Self::CrossDomain => "cross_domain",
            Self::File => "file",
        }
    }

    pub const fn is_span_bearing(self) -> bool {
        !matches!(self, Self::File)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceSliceHash([u8; 32]);

impl SourceSliceHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for SourceSliceHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for SourceSliceHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SourceSliceHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        crate::parse_lower_sha256(&wire)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchStrongAnchor {
    result_domain: MatchResultDomain,
    path: WorkspaceRelativePath,
    semantic_owner: Option<StableSemanticIdentity>,
    selected_source_sha256: Option<SourceSliceHash>,
    occurrence_ordinal: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchWeakAnchor {
    result_domain: MatchResultDomain,
    path: WorkspaceRelativePath,
    typed_key: OpaqueFindingKey,
}

impl MatchStrongAnchor {
    pub const fn result_domain(&self) -> MatchResultDomain {
        self.result_domain
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub const fn semantic_owner(&self) -> Option<&StableSemanticIdentity> {
        self.semantic_owner.as_ref()
    }

    pub const fn selected_source_sha256(&self) -> Option<SourceSliceHash> {
        self.selected_source_sha256
    }

    pub const fn occurrence_ordinal(&self) -> u32 {
        self.occurrence_ordinal
    }
}

impl MatchWeakAnchor {
    pub const fn result_domain(&self) -> MatchResultDomain {
        self.result_domain
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub const fn typed_key(&self) -> &OpaqueFindingKey {
        &self.typed_key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchFindingAnchor {
    Strong(MatchStrongAnchor),
    Weak(MatchWeakAnchor),
}

impl MatchFindingAnchor {
    pub fn strong(
        result_domain: MatchResultDomain,
        path: WorkspaceRelativePath,
        semantic_owner: Option<StableSemanticIdentity>,
        selected_source_sha256: Option<SourceSliceHash>,
        occurrence_ordinal: u32,
    ) -> Result<Self, MatchFindingAnchorError> {
        if semantic_owner
            .as_ref()
            .is_some_and(|owner| owner.path() != &path)
        {
            return Err(MatchFindingAnchorError::SemanticOwnerPathMismatch);
        }
        if result_domain.is_span_bearing() {
            if selected_source_sha256.is_none() {
                return Err(MatchFindingAnchorError::MissingSelectedSourceHash);
            }
        } else if semantic_owner.is_some()
            || selected_source_sha256.is_some()
            || occurrence_ordinal != 0
        {
            return Err(MatchFindingAnchorError::FileAnchorMustUseOnlyPath);
        }
        Ok(Self::Strong(MatchStrongAnchor {
            result_domain,
            path,
            semantic_owner,
            selected_source_sha256,
            occurrence_ordinal,
        }))
    }

    pub fn weak(
        result_domain: MatchResultDomain,
        path: WorkspaceRelativePath,
        typed_key: OpaqueFindingKey,
    ) -> Self {
        Self::Weak(MatchWeakAnchor {
            result_domain,
            path,
            typed_key,
        })
    }

    pub const fn result_domain(&self) -> MatchResultDomain {
        match self {
            Self::Strong(anchor) => anchor.result_domain,
            Self::Weak(anchor) => anchor.result_domain,
        }
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        match self {
            Self::Strong(anchor) => &anchor.path,
            Self::Weak(anchor) => &anchor.path,
        }
    }
}

impl MatchFindingAnchor {
    pub const fn stability(&self) -> FindingIdentityStability {
        match self {
            Self::Strong(_) => FindingIdentityStability::Strong,
            Self::Weak(_) => FindingIdentityStability::Weak,
        }
    }
}

impl RetainedSize for MatchStrongAnchor {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                self.path.as_str().len(),
                self.semantic_owner.as_ref().map_or(0, retained_extra),
            ],
        )
    }
}

impl RetainedSize for MatchWeakAnchor {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [self.path.as_str().len(), retained_extra(&self.typed_key)],
        )
    }
}

impl RetainedSize for MatchFindingAnchor {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Strong(anchor) => retained_extra(anchor),
                Self::Weak(anchor) => retained_extra(anchor),
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchFindingAnchorError {
    MissingSelectedSourceHash,
    FileAnchorMustUseOnlyPath,
    SemanticOwnerPathMismatch,
}

impl fmt::Display for MatchFindingAnchorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSelectedSourceHash => formatter
                .write_str("a span-bearing strong match anchor requires selected source bytes"),
            Self::FileAnchorMustUseOnlyPath => formatter.write_str(
                "a strong file anchor is identified only by its normalized workspace path",
            ),
            Self::SemanticOwnerPathMismatch => formatter
                .write_str("a strong match anchor semantic owner must belong to the anchor path"),
        }
    }
}

impl std::error::Error for MatchFindingAnchorError {}

impl Serialize for MatchFindingAnchor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Strong(anchor) => {
                let mut state = serializer.serialize_struct("MatchFindingAnchor", 6)?;
                state.serialize_field("type", "strong")?;
                state.serialize_field("result_domain", &anchor.result_domain)?;
                state.serialize_field("path", anchor.path.as_str())?;
                state.serialize_field("semantic_owner", &anchor.semantic_owner)?;
                state.serialize_field("selected_source_sha256", &anchor.selected_source_sha256)?;
                state.serialize_field("occurrence_ordinal", &anchor.occurrence_ordinal)?;
                state.end()
            }
            Self::Weak(anchor) => {
                let mut state = serializer.serialize_struct("MatchFindingAnchor", 4)?;
                state.serialize_field("type", "weak")?;
                state.serialize_field("result_domain", &anchor.result_domain)?;
                state.serialize_field("path", anchor.path.as_str())?;
                state.serialize_field("typed_key", &anchor.typed_key)?;
                state.end()
            }
        }
    }
}

/// Identity of one violated assertion at one captured node.
///
/// Capture assertions use a domain-separated digest of the path, selected
/// capture's canonical owner and source-slice hash, its ordinal among distinct
/// equal captures in source order, and the authored assert ID. The ordinal is
/// assigned from all subject rows before verdicts, and positions do not enter
/// the digest. Unscoped rewrite assertions use the file as their anchor.
///
/// A relational assertion's subject is a digest of its violated group instead,
/// built from source-derived row identities and never from a `StableId` key
/// value, because those can be lever-scoped semantic wire ids (#12029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionFindingAnchor {
    path: WorkspaceRelativePath,
    subject_ast_id: Box<str>,
    assert_id: Box<str>,
}

impl AssertionFindingAnchor {
    pub fn new(
        path: WorkspaceRelativePath,
        subject_ast_id: impl AsRef<str>,
        assert_id: impl AsRef<str>,
    ) -> Self {
        Self {
            path,
            subject_ast_id: subject_ast_id.as_ref().into(),
            assert_id: assert_id.as_ref().into(),
        }
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub fn subject_ast_id(&self) -> &str {
        &self.subject_ast_id
    }

    pub fn assert_id(&self) -> &str {
        &self.assert_id
    }

    pub const fn stability(&self) -> FindingIdentityStability {
        FindingIdentityStability::Strong
    }
}

impl Serialize for AssertionFindingAnchor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("AssertionFindingAnchor", 4)?;
        state.serialize_field("type", "strong")?;
        state.serialize_field("path", self.path.as_str())?;
        state.serialize_field("subject_ast_id", self.subject_ast_id.as_ref())?;
        state.serialize_field("assert_id", self.assert_id.as_ref())?;
        state.end()
    }
}

impl RetainedSize for AssertionFindingAnchor {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.path.as_str().len())
            .saturating_add(self.subject_ast_id.len())
            .saturating_add(self.assert_id.len())
    }
}

/// The wire shape of a match anchor, which is the one [`MatchFindingAnchor`]'s
/// own `Serialize` writes.
///
/// Both arms go back through the validating constructors, so a strong anchor
/// that lost its selected source hash, or whose semantic owner names another
/// file, is a load error rather than an anchor that would digest to an identity
/// no run could have minted.
impl<'de> Deserialize<'de> for MatchFindingAnchor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            Strong {
                result_domain: MatchResultDomain,
                path: String,
                semantic_owner: Option<StableSemanticIdentity>,
                selected_source_sha256: Option<SourceSliceHash>,
                occurrence_ordinal: u32,
            },
            Weak {
                result_domain: MatchResultDomain,
                path: String,
                typed_key: OpaqueFindingKey,
            },
        }

        match Wire::deserialize(deserializer)? {
            Wire::Strong {
                result_domain,
                path,
                semantic_owner,
                selected_source_sha256,
                occurrence_ordinal,
            } => Self::strong(
                result_domain,
                WorkspaceRelativePath::new(&path).map_err(de::Error::custom)?,
                semantic_owner,
                selected_source_sha256,
                occurrence_ordinal,
            )
            .map_err(de::Error::custom),
            Wire::Weak {
                result_domain,
                path,
                typed_key,
            } => Ok(Self::weak(
                result_domain,
                WorkspaceRelativePath::new(&path).map_err(de::Error::custom)?,
                typed_key,
            )),
        }
    }
}

impl<'de> Deserialize<'de> for AssertionFindingAnchor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            /// An assertion anchor is always strong, and says so on the wire.
            Strong {
                path: String,
                subject_ast_id: String,
                assert_id: String,
            },
        }

        let Wire::Strong {
            path,
            subject_ast_id,
            assert_id,
        } = Wire::deserialize(deserializer)?;
        Ok(Self::new(
            WorkspaceRelativePath::new(&path).map_err(de::Error::custom)?,
            subject_ast_id,
            assert_id,
        ))
    }
}
