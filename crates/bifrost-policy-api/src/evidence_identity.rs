//! Validated namespaced opaque identifiers for policy evidence.

use crate::{RetainedSize, should_escape_text_character};
use brokk_bifrost_analysis::analyzer::identifier::is_lower_alphanumeric;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

const MAX_ADAPTER_NAMESPACE_BYTES: usize = 128;
const MAX_OPAQUE_ID_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterNamespaceError {
    Empty,
    TooLong { max_bytes: usize },
    InvalidStart,
    InvalidEnd,
    InvalidCharacter { index: usize },
}

impl fmt::Display for AdapterNamespaceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("namespace must not be empty"),
            Self::TooLong { max_bytes } => {
                write!(formatter, "namespace must be at most {max_bytes} bytes")
            }
            Self::InvalidStart => {
                formatter.write_str("namespace must begin with a lowercase ASCII alphanumeric")
            }
            Self::InvalidEnd => {
                formatter.write_str("namespace must end with a lowercase ASCII alphanumeric")
            }
            Self::InvalidCharacter { index } => write!(
                formatter,
                "namespace has an invalid character at byte {index}"
            ),
        }
    }
}

impl std::error::Error for AdapterNamespaceError {}

#[doc(hidden)]
pub fn validate_namespace(value: &str) -> Result<(), AdapterNamespaceError> {
    if value.is_empty() {
        return Err(AdapterNamespaceError::Empty);
    }
    if value.len() > MAX_ADAPTER_NAMESPACE_BYTES {
        return Err(AdapterNamespaceError::TooLong {
            max_bytes: MAX_ADAPTER_NAMESPACE_BYTES,
        });
    }
    let bytes = value.as_bytes();
    if !is_lower_alphanumeric(bytes[0]) {
        return Err(AdapterNamespaceError::InvalidStart);
    }
    if !is_lower_alphanumeric(bytes[bytes.len() - 1]) {
        return Err(AdapterNamespaceError::InvalidEnd);
    }
    for (index, byte) in bytes.iter().copied().enumerate() {
        if !(is_lower_alphanumeric(byte) || matches!(byte, b'.' | b'-' | b'_')) {
            return Err(AdapterNamespaceError::InvalidCharacter { index });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterOpaqueIdError {
    Namespace(AdapterNamespaceError),
    EmptyValue,
    TooLong { max_bytes: usize },
    UnsafeCharacter,
}

impl fmt::Display for AdapterOpaqueIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(error) => write!(formatter, "invalid adapter namespace: {error}"),
            Self::EmptyValue => formatter.write_str("opaque identifier value must not be empty"),
            Self::TooLong { max_bytes } => {
                write!(
                    formatter,
                    "opaque identifier must be at most {max_bytes} bytes"
                )
            }
            Self::UnsafeCharacter => {
                formatter.write_str("opaque identifier must not contain control or bidi characters")
            }
        }
    }
}

impl std::error::Error for AdapterOpaqueIdError {}

fn namespaced_opaque_id(
    namespace: impl AsRef<str>,
    value: impl AsRef<str>,
) -> Result<Box<str>, AdapterOpaqueIdError> {
    let namespace = namespace.as_ref();
    validate_namespace(namespace).map_err(AdapterOpaqueIdError::Namespace)?;
    let value = value.as_ref();
    if value.is_empty() {
        return Err(AdapterOpaqueIdError::EmptyValue);
    }
    if value.chars().any(should_escape_text_character) {
        return Err(AdapterOpaqueIdError::UnsafeCharacter);
    }
    let length = namespace
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_add(value.len()))
        .ok_or(AdapterOpaqueIdError::TooLong {
            max_bytes: MAX_OPAQUE_ID_BYTES,
        })?;
    if length > MAX_OPAQUE_ID_BYTES {
        return Err(AdapterOpaqueIdError::TooLong {
            max_bytes: MAX_OPAQUE_ID_BYTES,
        });
    }
    Ok(format!("{namespace}:{value}").into_boxed_str())
}

/// Split one serialized opaque id back into the namespace and value it was
/// built from.
///
/// The wire spelling is `namespace:value` and a namespace is lower alphanumeric
/// with `.`, `-` and `_` (see `validate_namespace`), so the first colon is the
/// separator and no other reading of the string is possible. The two halves go
/// straight back through `try_new`, which is what re-checks them.
fn split_namespaced_opaque_id(wire: &str) -> Option<(&str, &str)> {
    wire.split_once(':')
}

macro_rules! define_adapter_opaque_id {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Box<str>);

        impl $name {
            pub fn try_new(
                namespace: impl AsRef<str>,
                value: impl AsRef<str>,
            ) -> Result<Self, AdapterOpaqueIdError> {
                namespaced_opaque_id(namespace, value).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let wire = String::deserialize(deserializer)?;
                let (namespace, value) = split_namespaced_opaque_id(&wire)
                    .ok_or_else(|| de::Error::custom(AdapterOpaqueIdError::EmptyValue))?;
                Self::try_new(namespace, value).map_err(de::Error::custom)
            }
        }

        impl RetainedSize for $name {
            fn retained_size(&self) -> usize {
                std::mem::size_of::<Self>().saturating_add(self.0.len())
            }
        }
    };
}

define_adapter_opaque_id!(OpaqueFindingKey);
define_adapter_opaque_id!(EvidenceRef);

#[doc(hidden)]
pub fn retain_sorted_evidence_refs(
    evidence_refs: &mut Vec<EvidenceRef>,
    retained: &[EvidenceRef],
) -> bool {
    let original_len = evidence_refs.len();
    evidence_refs.retain(|reference| retained.binary_search(reference).is_ok());
    evidence_refs.len() != original_len
}
define_adapter_opaque_id!(WitnessId);
define_adapter_opaque_id!(AnalysisFindingId);
define_adapter_opaque_id!(AnalysisEventRef);
define_adapter_opaque_id!(AnalysisSubjectRef);
define_adapter_opaque_id!(SourceScenarioId);
define_adapter_opaque_id!(TypestateScenarioId);
