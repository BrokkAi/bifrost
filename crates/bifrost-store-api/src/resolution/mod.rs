//! Storage-neutral resolution algebra and diagnostic contract.
pub mod completion_reasons;
pub mod frozen_reason;
pub use frozen_reason::{FrozenLabel, FrozenReason, ReasonLabel, SemanticLabel, UnlistedLabel};
pub mod memo;
pub mod model;
pub use model::*;
fn never_cancelled() -> bool {
    false
}
/// A demand for the content behind one typed runtime alias. The kind is
/// explicit: the same integer may name a semantic, a node and a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResolutionIdentityDigestKey {
    Semantic(SemanticId),
    Node(BindingNodeId),
    Path(PartialPathId),
    Fragment(BindingFragmentId),
}

macro_rules! identity_digest_key {
    ($ty:ty, $variant:ident) => {
        impl From<$ty> for ResolutionIdentityDigestKey {
            fn from(identity: $ty) -> Self {
                Self::$variant(identity)
            }
        }
        impl From<&$ty> for ResolutionIdentityDigestKey {
            fn from(identity: &$ty) -> Self {
                Self::$variant(*identity)
            }
        }
    };
}
identity_digest_key!(SemanticId, Semantic);
identity_digest_key!(BindingNodeId, Node);
identity_digest_key!(PartialPathId, Path);
identity_digest_key!(BindingFragmentId, Fragment);

impl ResolutionIdentityDigestKey {
    #[doc(hidden)]
    pub fn context_number(self) -> Option<u64> {
        match self {
            Self::Semantic(value) if value.is_context_local() => value.operation_local_number(),
            Self::Node(value) if value.is_context_local() => value.operation_local_number(),
            Self::Path(value) if value.is_context_local() => value.operation_local_number(),
            _ => None,
        }
        .map(|number| number & !model::CONTEXT_OPERATION_BASE)
    }

    #[doc(hidden)]
    pub fn operation_number(self) -> Option<u64> {
        match self {
            Self::Semantic(value) if !value.is_context_local() => value.operation_local_number(),
            Self::Node(value) if !value.is_context_local() => value.operation_local_number(),
            Self::Path(value) if !value.is_context_local() => value.operation_local_number(),
            _ => None,
        }
    }
}

pub trait ResolutionDiagnostics: Sync {
    fn recording(&self) -> bool;
    fn native_rejection_projection_active(&self) -> bool;
}

struct InertResolutionDiagnostics;

impl ResolutionDiagnostics for InertResolutionDiagnostics {
    fn recording(&self) -> bool {
        false
    }

    fn native_rejection_projection_active(&self) -> bool {
        false
    }
}

struct RegisteredResolutionDiagnostics {
    type_id: std::any::TypeId,
    provider: &'static dyn ResolutionDiagnostics,
}

static INERT_RESOLUTION_DIAGNOSTICS: InertResolutionDiagnostics = InertResolutionDiagnostics;
static RESOLUTION_DIAGNOSTICS: std::sync::OnceLock<RegisteredResolutionDiagnostics> =
    std::sync::OnceLock::new();

/// Register the engine-owned resolution diagnostics provider.
///
/// Re-registering the same provider instance is idempotent; registering a
/// competing provider panics instead of silently dropping engine diagnostics.
#[doc(hidden)]
pub fn register_resolution_diagnostics<P: ResolutionDiagnostics + 'static>(provider: &'static P) {
    let type_id = std::any::TypeId::of::<P>();
    let existing = RESOLUTION_DIAGNOSTICS
        .get_or_init(|| RegisteredResolutionDiagnostics { type_id, provider });
    assert!(
        existing.type_id == type_id && std::ptr::addr_eq(existing.provider, provider),
        "conflicting resolution diagnostics provider already registered"
    );
}

pub fn resolution_diagnostics() -> &'static dyn ResolutionDiagnostics {
    RESOLUTION_DIAGNOSTICS
        .get()
        .map_or(&INERT_RESOLUTION_DIAGNOSTICS, |registered| {
            registered.provider
        })
}

pub mod universe;
