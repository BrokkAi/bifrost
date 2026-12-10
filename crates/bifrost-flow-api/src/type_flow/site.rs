//! Type-flow observation-site contracts.

use brokk_bifrost_analysis::analyzer::ProjectFile;
use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteId, MemberAccessKind, ProcedureHandle, ProgramPointHandle, SourceSite, SourceSpan,
    UnknownReason, ValueId,
};

/// The purpose of one class-set observation site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeFlowSitePurpose {
    MemberAccess,
    PythonIteratorReturn,
}

/// One member access or Python iterator-return value observed by the solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberAccessSite {
    pub procedure: ProcedureHandle,
    pub point: ProgramPointHandle,
    /// The semantic value whose class set this member access reads.
    pub receiver: ValueId,
    /// The explicit call site when one backs this member operation. Synthetic
    /// implicit-protocol checks are call-shaped but have no source call site.
    pub call: Option<CallSiteId>,
    pub file: ProjectFile,
    pub span: SourceSpan,
    pub member: Box<str>,
    pub kind: MemberAccessKind,
    pub purpose: TypeFlowSitePurpose,
}

/// Why an arbitrary-name mutation prevents an absence proof at another site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicWriteEvidence {
    pub site: SourceSite,
    /// Why receiver identity is incomplete. A separate scope bit determines
    /// whether that uncertainty is global or constrained by `bounds`.
    pub reason: Option<UnknownReason>,
}

impl DynamicWriteEvidence {
    /// A stable source location suitable for a conditional finding sentence.
    pub fn location(&self) -> String {
        let path =
            brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::try_from_path(
                self.site.file.rel_path(),
            )
            .expect("a workspace write has a portable relative path");
        let position = self.site.span.start();
        format!(
            "{}:{}:{}",
            path.as_str(),
            position.line() + 1,
            position.byte_column() + 1
        )
    }

    pub fn origin(&self) -> String {
        let path =
            brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::try_from_path(
                self.site.file.rel_path(),
            )
            .expect("a workspace write has a portable relative path");
        let position = self.site.span.start();
        let scope = self
            .reason
            .as_ref()
            .map_or_else(|| "bounded".to_owned(), ToString::to_string);
        format!(
            "unknown:dynamic_field_write:{scope}:{}:{}:{}",
            path.as_str(),
            position.line() + 1,
            position.byte_column() + 1
        )
    }
}
