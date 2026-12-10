//! Validated stable semantic identities for policy evidence.

use crate::{
    AdapterNamespaceError, RetainedSize, should_escape_text_character, validate_namespace,
};
use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as update_length_prefixed;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::Sha256;
use std::fmt;

const MAX_SEMANTIC_KEY_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StableIdentityDerivation {
    CanonicalAstIdentity,
    CatalogEntry,
    ProtocolSubject,
    ProtocolViolationSite,
}

impl StableIdentityDerivation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalAstIdentity => "canonical_ast_identity",
            Self::CatalogEntry => "catalog_entry",
            Self::ProtocolSubject => "protocol_subject",
            Self::ProtocolViolationSite => "protocol_violation_site",
        }
    }
}

/// A stable semantic identity whose producer contract excludes coordinates and
/// snapshot-local handles.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StableSemanticIdentity {
    namespace: String,
    path: WorkspaceRelativePath,
    identity: StableSemanticIdentityKind,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum StableSemanticIdentityKind {
    Declaration {
        id: String,
    },
    Derived {
        derivation: StableIdentityDerivation,
        semantic_key: String,
    },
}

impl StableSemanticIdentity {
    pub fn try_new(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        derivation: StableIdentityDerivation,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        Self::try_new_for_derivation(namespace, path, derivation, semantic_key)
    }

    #[doc(hidden)]
    pub fn analyzer_declaration_id(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        id: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        let namespace = namespace.as_ref();
        validate_namespace(namespace).map_err(StableSemanticIdentityError::Namespace)?;
        let id = id.as_ref();
        validate_declaration_id(id)?;
        Ok(Self {
            namespace: namespace.to_string().into_boxed_str().into_string(),
            path,
            identity: StableSemanticIdentityKind::Declaration {
                id: id.to_string().into_boxed_str().into_string(),
            },
        })
    }

    #[doc(hidden)]
    pub fn canonical_ast_identity(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        Self::try_new_for_derivation(
            namespace,
            path,
            StableIdentityDerivation::CanonicalAstIdentity,
            semantic_key,
        )
    }

    /// Construct a stable identity for a catalog entry.
    pub fn catalog_entry(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        Self::try_new_for_derivation(
            namespace,
            path,
            StableIdentityDerivation::CatalogEntry,
            semantic_key,
        )
    }

    /// Construct a stable identity for a compiled protocol subject.
    pub fn protocol_subject(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        Self::try_new_for_derivation(
            namespace,
            path,
            StableIdentityDerivation::ProtocolSubject,
            semantic_key,
        )
    }

    /// Construct a stable identity for a compiled protocol violation site.
    pub fn protocol_violation_site(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        Self::try_new_for_derivation(
            namespace,
            path,
            StableIdentityDerivation::ProtocolViolationSite,
            semantic_key,
        )
    }

    fn try_new_for_derivation(
        namespace: impl AsRef<str>,
        path: WorkspaceRelativePath,
        derivation: StableIdentityDerivation,
        semantic_key: impl AsRef<str>,
    ) -> Result<Self, StableSemanticIdentityError> {
        let namespace = namespace.as_ref();
        validate_namespace(namespace).map_err(StableSemanticIdentityError::Namespace)?;
        let semantic_key = semantic_key.as_ref();
        validate_semantic_key(semantic_key)?;
        validate_derivation_shape(derivation, semantic_key)?;
        Ok(Self {
            namespace: namespace.to_string().into_boxed_str().into_string(),
            path,
            identity: StableSemanticIdentityKind::Derived {
                derivation,
                semantic_key: semantic_key.to_string().into_boxed_str().into_string(),
            },
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub const fn declaration_id(&self) -> Option<&str> {
        match &self.identity {
            StableSemanticIdentityKind::Declaration { id } => Some(id.as_str()),
            StableSemanticIdentityKind::Derived { .. } => None,
        }
    }

    pub const fn derivation(&self) -> Option<StableIdentityDerivation> {
        match self.identity {
            StableSemanticIdentityKind::Declaration { .. } => None,
            StableSemanticIdentityKind::Derived { derivation, .. } => Some(derivation),
        }
    }

    pub fn semantic_key(&self) -> Option<&str> {
        match &self.identity {
            StableSemanticIdentityKind::Declaration { .. } => None,
            StableSemanticIdentityKind::Derived { semantic_key, .. } => Some(semantic_key),
        }
    }
}

impl Serialize for StableSemanticIdentity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let field_count = match &self.identity {
            StableSemanticIdentityKind::Declaration { .. } => 3,
            StableSemanticIdentityKind::Derived { .. } => 4,
        };
        let mut state = serializer.serialize_struct("StableSemanticIdentity", field_count)?;
        state.serialize_field("namespace", &self.namespace)?;
        state.serialize_field("path", self.path.as_str())?;
        match &self.identity {
            StableSemanticIdentityKind::Declaration { id } => {
                state.serialize_field("id", id)?;
            }
            StableSemanticIdentityKind::Derived {
                derivation,
                semantic_key,
            } => {
                state.serialize_field("derivation", derivation)?;
                state.serialize_field("semantic_key", semantic_key)?;
            }
        }
        state.end()
    }
}

/// The wire shape of a stable semantic identity.
///
/// Deserialization goes back through the typed constructors, so a stored
/// declaration or derived identity that no longer validates is a load error
/// rather than an identity nothing minted.
impl<'de> Deserialize<'de> for StableSemanticIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DeclarationWire {
            namespace: String,
            path: String,
            id: String,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DerivedWire {
            namespace: String,
            path: String,
            derivation: StableIdentityDerivation,
            semantic_key: String,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Declaration(DeclarationWire),
            Derived(DerivedWire),
        }

        let wire = Wire::deserialize(deserializer)?;
        match wire {
            Wire::Declaration(wire) => {
                let path = WorkspaceRelativePath::new(&wire.path).map_err(de::Error::custom)?;
                Self::analyzer_declaration_id(wire.namespace, path, wire.id)
                    .map_err(de::Error::custom)
            }
            Wire::Derived(wire) => {
                let path = WorkspaceRelativePath::new(&wire.path).map_err(de::Error::custom)?;
                Self::try_new(wire.namespace, path, wire.derivation, wire.semantic_key)
                    .map_err(de::Error::custom)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StableSemanticIdentityError {
    Namespace(AdapterNamespaceError),
    EmptySemanticKey,
    SemanticKeyTooLong {
        max_bytes: usize,
    },
    UnsafeSemanticKeyCharacter,
    AbsoluteOrNativePathPrefix,
    CoordinateOrOffsetEncoding,
    DenseOrRunLocalHandle,
    InvalidDeclarationId,
    InvalidDerivationShape {
        derivation: StableIdentityDerivation,
    },
}

impl fmt::Display for StableSemanticIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(error) => write!(formatter, "invalid semantic namespace: {error}"),
            Self::EmptySemanticKey => formatter.write_str("semantic key must not be empty"),
            Self::SemanticKeyTooLong { max_bytes } => {
                write!(formatter, "semantic key must be at most {max_bytes} bytes")
            }
            Self::UnsafeSemanticKeyCharacter => {
                formatter.write_str("semantic key must not contain control or bidi characters")
            }
            Self::AbsoluteOrNativePathPrefix => formatter.write_str(
                "semantic key must not contain an absolute or native filesystem path prefix",
            ),
            Self::CoordinateOrOffsetEncoding => formatter
                .write_str("semantic key must not encode source coordinates or byte offsets"),
            Self::DenseOrRunLocalHandle => formatter
                .write_str("semantic key must not be a dense, snapshot-local, or run-local handle"),
            Self::InvalidDeclarationId => {
                formatter.write_str("declaration id must be a decl:v1 lowercase SHA-256 digest")
            }
            Self::InvalidDerivationShape { derivation } => write!(
                formatter,
                "semantic key does not satisfy the {} producer contract",
                derivation.as_str()
            ),
        }
    }
}

impl std::error::Error for StableSemanticIdentityError {}

fn validate_semantic_key(value: &str) -> Result<(), StableSemanticIdentityError> {
    if value.is_empty() {
        return Err(StableSemanticIdentityError::EmptySemanticKey);
    }
    if value.len() > MAX_SEMANTIC_KEY_BYTES {
        return Err(StableSemanticIdentityError::SemanticKeyTooLong {
            max_bytes: MAX_SEMANTIC_KEY_BYTES,
        });
    }
    if value.chars().any(should_escape_text_character) {
        return Err(StableSemanticIdentityError::UnsafeSemanticKeyCharacter);
    }
    if has_absolute_or_native_path_prefix(value) {
        return Err(StableSemanticIdentityError::AbsoluteOrNativePathPrefix);
    }
    if has_coordinate_or_offset_encoding(value) {
        return Err(StableSemanticIdentityError::CoordinateOrOffsetEncoding);
    }
    if has_dense_or_run_local_handle(value) {
        return Err(StableSemanticIdentityError::DenseOrRunLocalHandle);
    }
    Ok(())
}

fn validate_declaration_id(value: &str) -> Result<(), StableSemanticIdentityError> {
    let valid = value.strip_prefix("decl:v1:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    });
    if !valid {
        return Err(StableSemanticIdentityError::InvalidDeclarationId);
    }
    Ok(())
}

fn validate_derivation_shape(
    derivation: StableIdentityDerivation,
    semantic_key: &str,
) -> Result<(), StableSemanticIdentityError> {
    if derivation == StableIdentityDerivation::CanonicalAstIdentity {
        return validate_canonical_ast_key(semantic_key, derivation);
    }
    let valid = match derivation {
        StableIdentityDerivation::CanonicalAstIdentity => unreachable!("handled above"),
        StableIdentityDerivation::CatalogEntry
        | StableIdentityDerivation::ProtocolSubject
        | StableIdentityDerivation::ProtocolViolationSite => true,
    };
    if !valid {
        return Err(StableSemanticIdentityError::InvalidDerivationShape { derivation });
    }
    Ok(())
}

fn validate_canonical_ast_key(
    value: &str,
    derivation: StableIdentityDerivation,
) -> Result<(), StableSemanticIdentityError> {
    let segments = serde_json::from_str::<Vec<(String, Option<String>)>>(value)
        .map_err(|_| StableSemanticIdentityError::InvalidDerivationShape { derivation })?;
    if segments.is_empty() {
        return Err(StableSemanticIdentityError::InvalidDerivationShape { derivation });
    }
    for (kind, name) in &segments {
        if kind.is_empty()
            || !kind.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
        {
            return Err(StableSemanticIdentityError::InvalidDerivationShape { derivation });
        }
        validate_semantic_key(kind)?;
        if let Some(name) = name {
            validate_semantic_key(name)?;
        }
    }
    if !matches!(serde_json::to_string(&segments), Ok(canonical) if canonical == value) {
        return Err(StableSemanticIdentityError::InvalidDerivationShape { derivation });
    }
    Ok(())
}

fn has_absolute_or_native_path_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes
        .first()
        .is_some_and(|byte| matches!(byte, b'/' | b'\\'))
    {
        return true;
    }
    if value.to_ascii_lowercase().contains("file://")
        || bytes
            .windows(2)
            .any(|window| matches!(window, [b':', b'/'] | [b':', b'\\'] | [b'\\', b'\\']))
    {
        return true;
    }
    bytes.windows(3).any(|window| {
        window[0].is_ascii_alphabetic() && window[1] == b':' && matches!(window[2], b'/' | b'\\')
    })
}

fn has_coordinate_or_offset_encoding(value: &str) -> bool {
    if let Some((prefix, column)) = value.rsplit_once(':')
        && is_ascii_decimal(column)
        && let Some((file, line)) = prefix.rsplit_once(':')
        && !file.is_empty()
        && is_ascii_decimal(line)
    {
        return true;
    }

    let lowercase = value.to_ascii_lowercase();
    for separator in [':', '=', '@', '#'] {
        if let Some((label, number)) = lowercase.rsplit_once(separator)
            && is_ascii_decimal(number)
            && matches!(
                label.rsplit([':', '/', '\\']).next().unwrap_or(label),
                "offset" | "byte" | "byte-offset" | "byte_offset" | "line" | "column"
            )
        {
            return true;
        }
    }
    false
}

fn has_dense_or_run_local_handle(value: &str) -> bool {
    let lowercase = value.to_ascii_lowercase();
    if is_ascii_decimal(&lowercase) {
        return true;
    }
    let tokens = lowercase
        .split([':', '=', '@', '#', '/', '\\'])
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>();
    for pair in tokens.windows(2) {
        let dense_label = matches!(
            pair[0],
            "node"
                | "node-id"
                | "node_id"
                | "fact"
                | "row"
                | "slot"
                | "arena"
                | "handle"
                | "dense"
                | "run"
                | "snapshot"
        );
        let run_local_label = matches!(
            pair[0],
            "run-local" | "run_local" | "snapshot-local" | "snapshot_local"
        );
        if (dense_label && is_ascii_decimal(pair[1])) || run_local_label {
            return true;
        }
    }
    false
}

fn is_ascii_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

impl RetainedSize for StableSemanticIdentity {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.namespace.capacity())
            .saturating_add(self.path.as_str().len())
            .saturating_add(match &self.identity {
                StableSemanticIdentityKind::Declaration { id } => id.capacity(),
                StableSemanticIdentityKind::Derived { semantic_key, .. } => semantic_key.capacity(),
            })
    }
}

#[doc(hidden)]
pub fn update_stable_semantic_identity(hasher: &mut Sha256, identity: &StableSemanticIdentity) {
    update_length_prefixed(hasher, identity.namespace().as_bytes());
    update_length_prefixed(hasher, identity.path().as_str().as_bytes());
    match &identity.identity {
        StableSemanticIdentityKind::Declaration { id } => {
            update_length_prefixed(hasher, b"declaration_id");
            update_length_prefixed(hasher, id.as_bytes());
        }
        StableSemanticIdentityKind::Derived {
            derivation,
            semantic_key,
        } => {
            update_length_prefixed(hasher, derivation.as_str().as_bytes());
            update_length_prefixed(hasher, semantic_key.as_bytes());
        }
    }
}
