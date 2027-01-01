//! Per-language hooks for the shared JVM counterfactual rename.
//!
//! The rename core in `super::native_rename` is language-neutral: it
//! assembles exact edits through the shared `rename/exact.rs` machinery,
//! builds a hypothetical world from those edits, and requires the original
//! selected sites to equal the mapped hypothetical sites. That equality is
//! the fail-closed safety net for constructs whose JVM-visible names are
//! not editable source names. What differs by language is source admission
//! and reference-name projection (the `ExactRenameHooks` seam), the
//! counterfactual analyzer constructor and config clone, and resolution
//! readiness on the hypothetical analyzer. Those differences belong here,
//! beside — but separate from — the B1 reverse hooks in
//! `super::reverse_hooks`, which this trait reuses for delegate and inner
//! resolution.
//!
//! PR1 wires only the Java hooks. Kotlin (PR2) and Scala (PR3) add their
//! own implementations: `admit_source` through the shared per-language
//! parse helper, a local `reference_name_range` grammar walk, and a
//! counterfactual builder cloning that delegate's constructor. Unwired
//! languages fail closed as `unsupported` in `super::native_rename`.

use super::reverse_hooks::{JvmReverseLanguageHooks, jvm_reverse_hooks_for};
use crate::analyzer::java::JavaAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::rename::exact::{
    ExactRenameHooks, RenameEditCoordinateSegments, RenameSourceIssue, admit_selected_native_source,
};
use brokk_bifrost_analysis::analyzer::rename::{RenameEdit, RenameFailure};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeSite;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
use brokk_bifrost_analysis::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
use brokk_bifrost_analysis::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
use brokk_bifrost_core::cancellation::CancellationToken;
use std::collections::BTreeMap;
use std::sync::Arc;
use tree_sitter::{Node, Tree};

/// One admitted source under its counterfactual (edited) spelling, with
/// the exact edits that produced it for coordinate mapping back to the
/// original source.
pub(crate) struct CounterfactualFile {
    pub(crate) hypothetical: String,
    pub(crate) edits: Box<[RenameEdit]>,
}

impl CounterfactualFile {
    pub(crate) fn hypothetical_range_to_original(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Option<(usize, usize)> {
        Some((
            self.hypothetical_offset_to_original(start_byte)?,
            self.hypothetical_offset_to_original(end_byte)?,
        ))
    }

    fn hypothetical_offset_to_original(&self, offset: usize) -> Option<usize> {
        let mut delta = 0_i128;
        for segment in RenameEditCoordinateSegments::new(&self.edits) {
            let segment = segment.ok()?;
            if offset < segment.hypothetical_start {
                break;
            }
            if offset == segment.hypothetical_start {
                return Some(segment.original_start);
            }
            if offset < segment.hypothetical_end {
                return None;
            }
            if offset == segment.hypothetical_end {
                return Some(segment.original_end);
            }
            delta = segment.delta_after;
        }
        usize::try_from(i128::try_from(offset).ok()?.checked_sub(delta)?).ok()
    }
}

pub(crate) fn failure(kind: &'static str, message: impl Into<String>) -> RenameFailure {
    RenameFailure {
        kind,
        message: message.into(),
    }
}

/// Language-specific facts the shared JVM rename core needs, on top of the
/// exact-rename source hooks.
pub(crate) trait JvmRenameLanguageHooks: ExactRenameHooks<FileState = Tree> {
    /// The language these hooks describe.
    fn language(&self) -> Language;
    /// Diagnostic wording for this language ("Java", "Kotlin", "Scala").
    /// Interpolated into the shared failure messages; for Java it keeps
    /// every pre-move string verbatim.
    fn language_label(&self) -> &'static str;
    /// The B1 reverse hooks for this language: delegate and inner
    /// resolution for inverse selection, admission and declaration lookup.
    fn reverse_hooks(&self) -> &'static dyn JvmReverseLanguageHooks;
    /// Build the hypothetical-world analyzer over the whole workspace:
    /// edited files carry their hypothetical bytes, all other files their
    /// snapshot bytes. Per-language constructor and config clone.
    fn build_counterfactual_analyzer(
        &self,
        target_analyzer: &dyn IAnalyzer,
        files: &BTreeMap<ProjectFile, CounterfactualFile>,
    ) -> Result<Box<dyn IAnalyzer>, RenameFailure>;
    /// Require resolution readiness on a counterfactual analyzer built by
    /// `build_counterfactual_analyzer`, through the delegate's inner.
    fn ensure_counterfactual_ready(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<(), RenameFailure>;
}

/// Java rename hooks: the only hooks wired in PR1. The analyzer carried
/// here is the entry analyzer; the Java delegate is resolved from it on
/// each use, exactly as the pre-move `JavaRenameHooks(&JavaAnalyzer)`
/// resolved its delegate once. The rename core resolves the delegate
/// before assembly, so admission never runs without one.
pub(crate) struct JavaRenameHooks<'a>(pub(crate) &'a dyn IAnalyzer);

impl ExactRenameHooks for JavaRenameHooks<'_> {
    type FileState = Tree;

    fn admit_source(&self, file: &ProjectFile, source: &str) -> Result<Tree, RenameSourceIssue> {
        let java = resolve_analyzer::<JavaAnalyzer>(self.0)
            .expect("Java rename admission requires the Java delegate");
        admit_selected_native_source(java.inner(), file, source)?;
        brokk_bifrost_jvm::java::declarations::parse_tree(source)
            .ok_or(RenameSourceIssue::ParseFailed)
    }

    fn reference_name_range(
        &self,
        tree: &Tree,
        source: &str,
        site: &EdgeSite,
        target: &CodeUnit,
    ) -> Option<(usize, usize)> {
        reference_name_range(
            tree.root_node(),
            source,
            site.range.start_byte,
            site.range.end_byte,
            target,
        )
    }
}

impl JvmRenameLanguageHooks for JavaRenameHooks<'_> {
    fn language(&self) -> Language {
        Language::Java
    }

    fn language_label(&self) -> &'static str {
        "Java"
    }

    fn reverse_hooks(&self) -> &'static dyn JvmReverseLanguageHooks {
        jvm_reverse_hooks_for(Language::Java).expect("Java reverse hooks are registered")
    }

    fn build_counterfactual_analyzer(
        &self,
        target_analyzer: &dyn IAnalyzer,
        files: &BTreeMap<ProjectFile, CounterfactualFile>,
    ) -> Result<Box<dyn IAnalyzer>, RenameFailure> {
        let label = self.language_label();
        let java = resolve_analyzer::<JavaAnalyzer>(target_analyzer)
            .expect("Java counterfactual build requires the Java delegate");
        let project = java.inner().project();
        let root = project.root().to_path_buf();
        let all_files = project.all_files().map_err(|error| {
            failure(
                "incomplete_analysis",
                format!("cannot enumerate {label} rename workspace: {error}"),
            )
        })?;
        if let Some(file) = files.keys().find(|file| !all_files.contains(*file)) {
            return Err(failure(
                "incomplete_analysis",
                format!("{label} rename counterfactual file is not in the workspace: {file}"),
            ));
        }
        let objects = RevisionObjectDatabase::new_ephemeral(&[]).map_err(|error| {
            failure(
                "incomplete_analysis",
                format!("cannot open {label} rename counterfactual objects: {error}"),
            )
        })?;
        let mut changes = Vec::with_capacity(all_files.len());
        for file in all_files {
            let bytes = match files.get(&file) {
                Some(contents) => contents.hypothetical.as_bytes().to_vec(),
                None => project
                    .read_file_snapshot(&file)
                    .map_err(|error| {
                        failure(
                            "incomplete_analysis",
                            format!("cannot read {label} rename source for {file}: {error}"),
                        )
                    })?
                    .bytes()
                    .to_vec(),
            };
            changes.push(TreeChange::UpsertBytes {
                rel_path: file.rel_path().to_path_buf(),
                bytes,
                mode: 0o100644,
            });
        }
        let tree_oid = SyntheticTreeBuilder::build(&objects, None, &changes).map_err(|error| {
            failure(
                "incomplete_analysis",
                format!("cannot build {label} rename counterfactual tree: {error}"),
            )
        })?;
        let tree_project = Arc::new(
            RevisionImageProject::from_tree(
                Arc::new(objects),
                tree_oid,
                root.clone(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(root),
                    host_config_dir: None,
                    ..Default::default()
                },
                Vec::new(),
                None,
            )
            .map_err(|error| {
                failure(
                    "incomplete_analysis",
                    format!("cannot open {label} rename counterfactual tree: {error}"),
                )
            })?,
        );
        let mut store_context =
            ephemeral_store_context(tree_project.as_ref()).map_err(|error| {
                failure(
                    "incomplete_analysis",
                    format!("cannot open {label} rename counterfactual store: {error}"),
                )
            })?;
        store_context.allow_hosted_writes = true;
        store_context.revision_blobs = Some(tree_project.blob_identities());
        let config = java.inner().analyzer_config().clone();
        JavaAnalyzer::new_with_config_store_context(tree_project, config, store_context, None)
            .map(|analyzer| Box::new(analyzer) as Box<dyn IAnalyzer>)
            .map_err(|error| {
                failure(
                    "incomplete_analysis",
                    format!("cannot build counterfactual {label} analyzer: {error}"),
                )
            })
    }

    fn ensure_counterfactual_ready(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<(), RenameFailure> {
        let label = self.language_label();
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer)
            .expect("counterfactual Java analyzer resolution requires the Java delegate");
        match java
            .inner()
            .ensure_resolution_for_tool(cancellation, cancellation)
        {
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => Ok(()),
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => Err(
                failure("cancelled", format!("native {label} rename was cancelled")),
            ),
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared {
                cause,
                missing_count,
            }) => Err(failure(
                "incomplete_analysis",
                format!(
                    "counterfactual {label} resolution is not ready: {}",
                    cause.files_message(missing_count)
                ),
            )),
            Ok(outcome) => Err(failure(
                "incomplete_analysis",
                format!("counterfactual {label} resolution is not ready: {outcome:?}"),
            )),
            Err(error) => Err(failure(
                "incomplete_analysis",
                format!("cannot prepare counterfactual {label} resolution: {error}"),
            )),
        }
    }
}

/// Java grammar walk for one inverse reference site: the exact segment of
/// the target's name inside the site range. Import declarations select
/// their segment by static/wildcard/class rules; everywhere else the
/// innermost `identifier | type_identifier` spelling the target wins.
fn reference_name_range(
    root: Node<'_>,
    source: &str,
    start_byte: usize,
    end_byte: usize,
    target: &CodeUnit,
) -> Option<(usize, usize)> {
    if start_byte > end_byte || source.get(start_byte..end_byte).is_none() {
        return None;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "import_declaration"
            && node.start_byte() <= start_byte
            && end_byte <= node.end_byte()
        {
            let is_static = (0..node.child_count()).any(|index| {
                node.child(index)
                    .is_some_and(|child| child.kind() == "static")
            });
            let is_wildcard = (0..node.child_count()).any(|index| {
                node.child(index)
                    .is_some_and(|child| child.kind() == "asterisk")
            });
            let path = (0..node.named_child_count())
                .filter_map(|index| node.named_child(index))
                .find(|child| matches!(child.kind(), "identifier" | "scoped_identifier"))?;
            let mut segments = Vec::new();
            let mut path_stack = vec![path];
            while let Some(segment) = path_stack.pop() {
                if segment.kind() == "identifier" {
                    segments.push(segment);
                    continue;
                }
                let mut children = (0..segment.named_child_count())
                    .filter_map(|index| segment.named_child(index))
                    .collect::<Vec<_>>();
                children.reverse();
                path_stack.extend(children);
            }
            let index = if is_static
                && !is_wildcard
                && target.is_class()
                && !target.owner_is_type_scope()
            {
                // A top-level type in `import static Owner.member` is the
                // owner segment. A nested type is itself the imported member.
                segments.len().checked_sub(2)?
            } else if (is_static && !is_wildcard) || target.is_class() {
                segments.len().checked_sub(1)?
            } else {
                return None;
            };
            let segment = *segments.get(index)?;
            if start_byte <= segment.start_byte()
                && segment.end_byte() <= end_byte
                && source.get(segment.start_byte()..segment.end_byte()) == Some(target.identifier())
            {
                return Some((segment.start_byte(), segment.end_byte()));
            }
            return None;
        }
        let mut children = (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .filter(|child| child.start_byte() <= end_byte && start_byte <= child.end_byte())
            .collect::<Vec<_>>();
        children.reverse();
        stack.extend(children);
    }

    let mut candidates = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "type_identifier")
            && start_byte <= node.start_byte()
            && node.end_byte() <= end_byte
            && source.get(node.start_byte()..node.end_byte()) == Some(target.identifier())
        {
            candidates.push((node.start_byte(), node.end_byte()));
        }
        let mut children = (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .filter(|child| child.start_byte() <= end_byte && start_byte <= child.end_byte())
            .collect::<Vec<_>>();
        children.reverse();
        stack.extend(children);
    }
    candidates.sort_unstable();
    candidates.pop()
}
