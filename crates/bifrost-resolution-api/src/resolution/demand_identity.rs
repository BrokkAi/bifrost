//! Identities for a demand execution environment.
use super::model::{EndpointSignature, SemanticId};

/// Identity of an execution environment inside one selected request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct EnvironmentId(pub usize);

pub const CALLER_ENVIRONMENT: EnvironmentId = EnvironmentId(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ReferenceKey {
    pub reference: SemanticId,
    pub environment: EnvironmentId,
}

impl ReferenceKey {
    pub fn caller(reference: SemanticId) -> Self {
        Self {
            reference,
            environment: CALLER_ENVIRONMENT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct RelationKey {
    pub endpoint: EndpointSignature,
    pub environment: EnvironmentId,
}

impl RelationKey {
    pub fn caller(endpoint: EndpointSignature) -> Self {
        Self {
            endpoint,
            environment: CALLER_ENVIRONMENT,
        }
    }
}

impl std::ops::Deref for RelationKey {
    type Target = EndpointSignature;

    fn deref(&self) -> &Self::Target {
        &self.endpoint
    }
}
