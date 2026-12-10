use crate::engine::{engine, handle::BackendBox};

/// Complete occurrence and lexical-environment products shared by a caller's
/// explicitly bounded batch of structural queries.
///
/// Reuse is fail-closed: it requires an exact workspace content identity,
/// semantic-model snapshot, and matching occurrence derivation options.
/// Incomplete and cancelled products remain query-local, as do diagnostic
/// suppression, budgets and completion.
/// A session created with [`CodeQueryRowFamilySession::for_ast_ids`] is a
/// correlated batch: execute its `binding_of` query before its scope query so
/// the latter can project the declaring scopes the former reached.
///
/// One owner holds the session and the executor takes it by `&mut`; the
/// stores drop with it.
#[doc(hidden)]
#[derive(Debug)]
pub struct CodeQueryRowFamilySession(BackendBox);

impl CodeQueryRowFamilySession {
    #[doc(hidden)]
    pub fn from_backend(backend: BackendBox) -> Self {
        Self(backend)
    }

    #[doc(hidden)]
    pub fn backend_mut(&mut self) -> &mut BackendBox {
        &mut self.0
    }

    /// Create a session whose occurrence seeds can observe only the AST
    /// identities a correlated caller will join. A scope seed in this session
    /// projects declaring scopes recorded by preceding `binding_of` queries.
    #[doc(hidden)]
    pub fn for_ast_ids(ast_ids: Vec<String>) -> Self {
        engine().new_row_family_session_for_ast_ids(ast_ids)
    }
}

impl Default for CodeQueryRowFamilySession {
    fn default() -> Self {
        engine().new_row_family_session()
    }
}
