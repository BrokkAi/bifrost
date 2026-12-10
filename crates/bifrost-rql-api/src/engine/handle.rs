//! Opaque, backend-owned state carried through the public RQL contract types.
//!
//! The contract crate cannot name executor-internal types such as the pipeline
//! rows a retained prefix holds. A handle stores one such value behind
//! `dyn Any`; only the backend, which knows the concrete type, can look inside.

use std::{any::Any, fmt, sync::Arc};

/// Backend-owned state shared by `Arc`: cloning a handle shares the allocation,
/// exactly as cloning the `Arc` it replaces did.
#[derive(Clone)]
pub struct BackendArc(Arc<dyn Any + Send + Sync>);

impl BackendArc {
    #[doc(hidden)]
    pub fn new<T: Any + Send + Sync>(backend: Arc<T>) -> Self {
        Self(backend)
    }

    #[doc(hidden)]
    pub fn downcast_ref<T: Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl fmt::Debug for BackendArc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendArc").finish_non_exhaustive()
    }
}

/// Backend-owned state with exactly one owner: it moves and never clones.
pub struct BackendBox(Box<dyn Any + Send + Sync>);

impl BackendBox {
    #[doc(hidden)]
    pub fn new<T: Any + Send + Sync>(backend: T) -> Self {
        Self(Box::new(backend))
    }

    #[doc(hidden)]
    pub fn downcast_ref<T: Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }

    #[doc(hidden)]
    pub fn downcast_mut<T: Any>(&mut self) -> Option<&mut T> {
        self.0.downcast_mut()
    }

    /// Recover the owned value, or give the handle back unchanged when it
    /// holds a different type.
    #[doc(hidden)]
    pub fn into_inner<T: Any + Send + Sync>(self) -> Result<T, Self> {
        self.0.downcast::<T>().map(|value| *value).map_err(Self)
    }
}

impl fmt::Debug for BackendBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendBox").finish_non_exhaustive()
    }
}
