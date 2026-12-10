//! Policy run scope and its exact retained storage.

use crate::{PolicySourceLocation, RetainedSize, retained_extra, tighten_vec};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::mem::size_of;

/// How a run's roots or endpoints were scoped against a request restriction.
///
/// - `changed-range`: bound sinks only in the procedures it examined, so an
///   empty result says nothing about sinks outside them.
/// - `selected-roots`: the exact sorted, deduplicated workspace-relative
///   `seed_files` (explicit `[]` for an empty selection) fence ordinary
///   findings by primary location. Eligible policies restrict their starting
///   roots. Fallback evaluation keeps its authored domain. Diagnostics and
///   completion describe the domain the evaluator actually examined.
/// - `workspace`: considered the whole workspace; `widened` names why the
///   request did not narrow it, and `fallback_origin` carries typed attribution
///   when a resident selected-roots request fell back to whole-repository
///   evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRunScope {
    payload: PolicyRunScopePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolicyRunScopePayload {
    Workspace {
        widened: Vec<String>,
        fallback_origin: Option<PolicyRunScopeFallbackOrigin>,
    },
    ChangedRange {
        examined_procedures: Vec<PolicySourceLocation>,
        widened: Vec<String>,
    },
    #[allow(dead_code)] // Constructed via PolicyRunScope::selected_roots (Slice B).
    SelectedRoots {
        seed_files: Vec<WorkspaceRelativePath>,
    },
}

/// The kinds of [`PolicyRunScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRunScopeKind {
    Workspace,
    ChangedRange,
    SelectedRoots,
}

/// Typed attribution for a `workspace` scope that fell back from a narrower
/// request mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRunScopeFallbackOrigin {
    ResidentSelectedRoots,
}

struct SerializeWorkspacePathSlice<'a>(&'a [WorkspaceRelativePath]);

impl Serialize for SerializeWorkspacePathSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for path in self.0 {
            seq.serialize_element(path.as_str())?;
        }
        seq.end()
    }
}

impl Serialize for PolicyRunScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.payload {
            PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin,
            } => {
                let mut field_count = 1;
                if !widened.is_empty() {
                    field_count += 1;
                }
                if fallback_origin.is_some() {
                    field_count += 1;
                }
                let mut state = serializer.serialize_struct("PolicyRunScope", field_count)?;
                state.serialize_field("kind", &PolicyRunScopeKind::Workspace)?;
                if !widened.is_empty() {
                    state.serialize_field("widened", widened)?;
                }
                if let Some(origin) = fallback_origin {
                    state.serialize_field("fallback_origin", origin)?;
                }
                state.end()
            }
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            } => {
                let field_count = if widened.is_empty() { 2 } else { 3 };
                let mut state = serializer.serialize_struct("PolicyRunScope", field_count)?;
                state.serialize_field("kind", &PolicyRunScopeKind::ChangedRange)?;
                state.serialize_field("examined_procedures", examined_procedures)?;
                if !widened.is_empty() {
                    state.serialize_field("widened", widened)?;
                }
                state.end()
            }
            PolicyRunScopePayload::SelectedRoots { seed_files } => {
                let mut state = serializer.serialize_struct("PolicyRunScope", 2)?;
                state.serialize_field("kind", &PolicyRunScopeKind::SelectedRoots)?;
                state.serialize_field("seed_files", &SerializeWorkspacePathSlice(seed_files))?;
                state.end()
            }
        }
    }
}

impl PolicyRunScope {
    /// A run that considered every endpoint of the workspace.
    #[doc(hidden)]
    pub const fn workspace(widened: Vec<String>) -> Self {
        Self {
            payload: PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin: None,
            },
        }
    }

    /// A resident selected-roots request that fell back to whole-repository
    /// evaluation for this policy, carrying typed resident-fallback attribution
    /// alongside its widening reasons.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    #[doc(hidden)]
    pub fn resident_workspace_fallback(mut widened: Vec<String>) -> Self {
        tighten_vec(&mut widened);
        Self {
            payload: PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin: Some(PolicyRunScopeFallbackOrigin::ResidentSelectedRoots),
            },
        }
    }

    /// A run that bound sinks only in `examined_procedures`.
    #[doc(hidden)]
    pub const fn changed_range(
        examined_procedures: Vec<PolicySourceLocation>,
        widened: Vec<String>,
    ) -> Self {
        Self {
            payload: PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            },
        }
    }

    /// A run whose eligible positive starting roots were restricted to
    /// `seed_files` in a resident workspace evaluation.
    ///
    /// Paths are canonicalized into exact sorted, deduplicated order; an empty
    /// selection is preserved explicitly as `seed_files: []`.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    #[doc(hidden)]
    pub fn selected_roots(seed_files: impl IntoIterator<Item = WorkspaceRelativePath>) -> Self {
        let mut seed_files: Vec<WorkspaceRelativePath> = seed_files.into_iter().collect();
        seed_files.sort();
        seed_files.dedup();
        tighten_vec(&mut seed_files);
        Self {
            payload: PolicyRunScopePayload::SelectedRoots { seed_files },
        }
    }

    pub const fn kind(&self) -> PolicyRunScopeKind {
        match self.payload {
            PolicyRunScopePayload::Workspace { .. } => PolicyRunScopeKind::Workspace,
            PolicyRunScopePayload::ChangedRange { .. } => PolicyRunScopeKind::ChangedRange,
            PolicyRunScopePayload::SelectedRoots { .. } => PolicyRunScopeKind::SelectedRoots,
        }
    }

    pub fn examined_procedures(&self) -> &[PolicySourceLocation] {
        match &self.payload {
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                ..
            } => examined_procedures,
            PolicyRunScopePayload::Workspace { .. }
            | PolicyRunScopePayload::SelectedRoots { .. } => &[],
        }
    }

    /// Exact sorted, deduplicated workspace-relative positive starting roots
    /// for a `selected-roots` scope (empty slice for other scope kinds).
    pub fn seed_files(&self) -> &[WorkspaceRelativePath] {
        match &self.payload {
            PolicyRunScopePayload::SelectedRoots { seed_files } => seed_files,
            PolicyRunScopePayload::Workspace { .. }
            | PolicyRunScopePayload::ChangedRange { .. } => &[],
        }
    }

    pub fn widened(&self) -> &[String] {
        match &self.payload {
            PolicyRunScopePayload::Workspace { widened, .. }
            | PolicyRunScopePayload::ChangedRange { widened, .. } => widened,
            PolicyRunScopePayload::SelectedRoots { .. } => &[],
        }
    }

    /// Typed fallback attribution for a `workspace` scope, when present.
    pub const fn fallback_origin(&self) -> Option<PolicyRunScopeFallbackOrigin> {
        match self.payload {
            PolicyRunScopePayload::Workspace {
                fallback_origin, ..
            } => fallback_origin,
            PolicyRunScopePayload::ChangedRange { .. }
            | PolicyRunScopePayload::SelectedRoots { .. } => None,
        }
    }

    /// Whether this scope represents a resident selected-roots request that
    /// fell back to whole-workspace evaluation.
    pub const fn is_resident_workspace_fallback(&self) -> bool {
        matches!(
            self.fallback_origin(),
            Some(PolicyRunScopeFallbackOrigin::ResidentSelectedRoots)
        )
    }
}

impl RetainedSize for PolicyRunScope {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match &self.payload {
            PolicyRunScopePayload::Workspace { widened, .. } => retained_extra(widened),
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            } => retained_extra(examined_procedures).saturating_add(retained_extra(widened)),
            PolicyRunScopePayload::SelectedRoots { seed_files } => retained_extra(seed_files),
        })
    }
}
