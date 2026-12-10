//! This consumer stays Java-only because its caller-syntax projection uses
//! Java grammar rules; target-general inverse rows do not generalize syntax.
//! Test-support Java rename from complete selected inverse evidence.
//!
//! Only selected proven edges authorize edits, and the same selected inverse
//! query checks the counterfactual world and actual peer-language inventory.

use crate::analyzer::java::JavaAnalyzer;
use brokk_bifrost_analysis::analyzer::rename::exact::{
    AssembledExactRename, ExactRenameEditIssue, ExactRenameHooks, RenameAssemblyIssue,
    RenameAssemblyLimits, RenameEditCoordinateSegments, RenameSourceIssue,
    admit_selected_native_source, assemble_exact_rename, check_rename_authority,
    describe_incomplete_inventory,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeSite;

use crate::analyzer::java::selected_reverse::JavaSelectedReverseOutcome;

use crate::analyzer::java::selected_reverse::java_selected_inverse_for;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::rename::MAX_RENAME_IDENTIFIER_BYTES;

use brokk_bifrost_analysis::analyzer::rename::RenameEdit;

use brokk_bifrost_analysis::analyzer::rename::RenameFailure;

use brokk_bifrost_analysis::analyzer::rename::RenameResult;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_FILES;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_USAGES;

use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
use brokk_bifrost_analysis::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
use brokk_bifrost_analysis::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tree_sitter::{Node, Tree};

/// Native Java rename provider, kept outside production dispatch.
pub struct JavaNativeRenameProvider;

impl brokk_bifrost_analysis::analyzer::rename::RenameProvider for JavaNativeRenameProvider {
    fn rename(
        &self,
        analyzer: &dyn IAnalyzer,
        project: &dyn Project,
        target: &CodeUnit,
        new_name: &str,
    ) -> Result<RenameResult, RenameFailure> {
        let java = resolve_analyzer::<JavaAnalyzer>(analyzer).ok_or_else(|| {
            failure(
                "incomplete_analysis",
                "selected Java analyzer is unavailable",
            )
        })?;
        java_native_rename(
            java,
            project,
            target,
            new_name,
            &CancellationToken::default(),
        )
    }
}

struct CounterfactualFile {
    hypothetical: String,
    edits: Box<[RenameEdit]>,
}

impl CounterfactualFile {
    fn hypothetical_range_to_original(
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

/// Test-support entry point for comparing native Java rename with the
/// incumbent `symbol_rename` implementation.
pub fn java_native_rename(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    target: &CodeUnit,
    new_name: &str,
    cancellation: &CancellationToken,
) -> Result<RenameResult, RenameFailure> {
    use brokk_bifrost_analysis::analyzer::common::is_valid_rename_identifier;

    let java = resolve_analyzer::<JavaAnalyzer>(analyzer).ok_or_else(|| {
        failure(
            "incomplete_analysis",
            "selected Java analyzer is unavailable",
        )
    })?;
    if target.source().declaration_language() != Language::Java {
        return Err(failure(
            "unsupported",
            "native Java rename requires a Java declaration",
        ));
    }
    if new_name.len() > MAX_RENAME_IDENTIFIER_BYTES
        || !is_valid_rename_identifier(Language::Java, new_name)
    {
        return Err(failure(
            "invalid_name",
            "invalid Java replacement identifier",
        ));
    }
    if cancellation.is_cancelled() {
        return Err(failure("cancelled", "native Java rename was cancelled"));
    }

    let generation = project.analysis_generation();
    refuse_unproven_override_group(java, target)?;
    let original = match java_selected_inverse_for(java, target, cancellation) {
        JavaSelectedReverseOutcome::Ready(answer) => answer,
        outcome => {
            return Err(failure(
                "incomplete_analysis",
                format!("native Java inverse selection failed: {outcome:?}"),
            ));
        }
    };
    let assembled = assemble_exact_rename(
        java,
        project,
        target,
        new_name,
        &original,
        RenameAssemblyLimits {
            max_usages: DEFAULT_MAX_USAGES,
            max_files: DEFAULT_MAX_FILES,
        },
        cancellation,
        &JavaRenameHooks(java),
    )
    .map_err(rename_assembly_failure)?
    .ok_or_else(|| failure("cancelled", "native Java rename was cancelled"))?;
    let (result, counterfactual_files) = build_counterfactual_files(assembled);

    let hypothetical_java = counterfactual_analyzer(java, &counterfactual_files)?;
    match hypothetical_java
        .inner()
        .ensure_resolution_for_tool(cancellation, cancellation)
    {
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => {
            return Err(failure("cancelled", "native Java rename was cancelled"));
        }
        Ok(outcome) => {
            return Err(failure(
                "incomplete_analysis",
                format!("counterfactual Java resolution is not ready: {outcome:?}"),
            ));
        }
        Err(error) => {
            return Err(failure(
                "incomplete_analysis",
                format!("cannot prepare counterfactual Java resolution: {error}"),
            ));
        }
    }
    let original_parent = java.parent_of(target);
    let hypothetical_target = find_counterfactual_target(
        &hypothetical_java,
        target,
        original_parent.as_ref(),
        new_name,
    )?;
    let hypothetical =
        match java_selected_inverse_for(&hypothetical_java, &hypothetical_target, cancellation) {
            JavaSelectedReverseOutcome::Ready(answer) => answer,
            outcome => {
                return Err(failure(
                    "incomplete_analysis",
                    format!("counterfactual Java inverse selection failed: {outcome:?}"),
                ));
            }
        };
    require_complete_proven(&hypothetical, "counterfactual")?;
    let original_sites = inverse_site_positions(&original, None)?;
    let hypothetical_sites = inverse_site_positions(&hypothetical, Some(&counterfactual_files))?;
    if original_sites != hypothetical_sites {
        return Err(failure(
            "capture_or_rebinding",
            format!(
                "Java rename changes selected binding sites: original={original_sites:?}, counterfactual={hypothetical_sites:?}"
            ),
        ));
    }
    if check_rename_authority(project, generation, cancellation).is_err() {
        return Err(failure(
            "incomplete_analysis",
            "native Java rename was cancelled or selected generation changed",
        ));
    }
    Ok(result)
}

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

fn build_counterfactual_files(
    assembled: AssembledExactRename,
) -> (RenameResult, BTreeMap<ProjectFile, CounterfactualFile>) {
    let AssembledExactRename { result, sources } = assembled;
    let mut files = sources
        .into_iter()
        .map(|(file, hypothetical)| {
            (
                file,
                CounterfactualFile {
                    hypothetical,
                    edits: Box::default(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    for file_edits in &result.files {
        let contents = files
            .get_mut(&file_edits.file)
            .expect("rename source was admitted");
        for edit in file_edits.edits.iter().rev() {
            contents
                .hypothetical
                .replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
        }
        contents.edits = file_edits.edits.clone().into_boxed_slice();
    }
    (result, files)
}

struct JavaRenameHooks<'a>(&'a JavaAnalyzer);

impl ExactRenameHooks for JavaRenameHooks<'_> {
    type FileState = Tree;

    fn admit_source(&self, file: &ProjectFile, source: &str) -> Result<Tree, RenameSourceIssue> {
        admit_selected_native_source(&self.0.inner, file, source)?;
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

fn rename_assembly_failure(issue: RenameAssemblyIssue<'_>) -> RenameFailure {
    let message = match issue {
        RenameAssemblyIssue::IncompleteInventory(result)
        | RenameAssemblyIssue::UnprovenInventory(result) => {
            format!(
                "original Java inverse evidence is incomplete or unproven: {}",
                describe_incomplete_inventory(result)
            )
        }
        RenameAssemblyIssue::TooManyUsages(count) => {
            return failure(
                "too_many_callsites",
                format!("native Java rename exceeds the usage limit: {count}"),
            );
        }
        RenameAssemblyIssue::TooManyFiles => {
            return failure(
                "too_many_files",
                "native Java rename exceeds the file limit",
            );
        }
        RenameAssemblyIssue::ReadSource(error) => error.to_string(),
        RenameAssemblyIssue::Source {
            file,
            issue: RenameSourceIssue::ContentChanged,
        } => format!("native Java rename source differs from selected content: {file}"),
        RenameAssemblyIssue::Source {
            file,
            issue: RenameSourceIssue::ParseFailed,
        } => format!("cannot parse selected Java source: {file}"),
        RenameAssemblyIssue::MissingReferenceName(site) => format!(
            "selected Java reference does not expose one structured target identifier: {site:?}"
        ),
        RenameAssemblyIssue::MissingDeclarationName => {
            "native Java rename target has no structured declaration name".into()
        }
        RenameAssemblyIssue::RangeOutsideSource { file, range } => {
            format!("native Java inverse range is outside {file}: {range:?}")
        }
        RenameAssemblyIssue::DeclarationSpellingMismatch => {
            "native Java declaration range does not contain its structured identifier".into()
        }
        RenameAssemblyIssue::Edit(ExactRenameEditIssue::Overlap) => {
            "native Java rename edits overlap".into()
        }
        RenameAssemblyIssue::Edit(ExactRenameEditIssue::InexactReplacement(edit)) => {
            format!("native Java rename edit is not an exact identifier replacement: {edit:?}")
        }
    };
    failure("incomplete_analysis", message)
}

fn counterfactual_analyzer(
    java: &JavaAnalyzer,
    files: &BTreeMap<ProjectFile, CounterfactualFile>,
) -> Result<JavaAnalyzer, RenameFailure> {
    let project = java.inner.project();
    let root = project.root().to_path_buf();
    let all_files = project.all_files().map_err(|error| {
        failure(
            "incomplete_analysis",
            format!("cannot enumerate Java rename workspace: {error}"),
        )
    })?;
    if let Some(file) = files.keys().find(|file| !all_files.contains(*file)) {
        return Err(failure(
            "incomplete_analysis",
            format!("Java rename counterfactual file is not in the workspace: {file}"),
        ));
    }
    let objects = RevisionObjectDatabase::new_ephemeral(&[]).map_err(|error| {
        failure(
            "incomplete_analysis",
            format!("cannot open Java rename counterfactual objects: {error}"),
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
                        format!("cannot read Java rename source for {file}: {error}"),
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
            format!("cannot build Java rename counterfactual tree: {error}"),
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
                format!("cannot open Java rename counterfactual tree: {error}"),
            )
        })?,
    );
    let mut store_context = ephemeral_store_context(tree_project.as_ref()).map_err(|error| {
        failure(
            "incomplete_analysis",
            format!("cannot open Java rename counterfactual store: {error}"),
        )
    })?;
    store_context.allow_hosted_writes = true;
    store_context.revision_blobs = Some(tree_project.blob_identities());
    let config = java.inner().analyzer_config().clone();
    JavaAnalyzer::new_with_config_store_context(tree_project, config, store_context, None).map_err(
        |error| {
            failure(
                "incomplete_analysis",
                format!("cannot build counterfactual Java analyzer: {error}"),
            )
        },
    )
}

fn find_counterfactual_target(
    java: &JavaAnalyzer,
    target: &CodeUnit,
    original_parent: Option<&CodeUnit>,
    new_name: &str,
) -> Result<CodeUnit, RenameFailure> {
    let mut matches = java
        .declarations(target.source())
        .into_iter()
        .filter(|candidate| {
            candidate.identifier() == new_name
                && candidate.kind() == target.kind()
                && candidate.signature() == target.signature()
                && java.parent_of(candidate).as_ref() == original_parent
        })
        .collect::<Vec<_>>();
    matches.sort();
    matches.dedup();
    match matches.as_slice() {
        [candidate] => Ok(candidate.clone()),
        _ => Err(failure(
            "capture_or_rebinding",
            format!("counterfactual Java target is absent or ambiguous: {matches:?}"),
        )),
    }
}

fn inverse_site_positions(
    result: &EdgeDerivationResult,
    counterfactual: Option<&BTreeMap<ProjectFile, CounterfactualFile>>,
) -> Result<BTreeSet<(ProjectFile, usize, usize)>, RenameFailure> {
    let mut sites = BTreeSet::new();
    for edge in &result.edges {
        let (start, end) =
            if let Some(file) = counterfactual.and_then(|files| files.get(&edge.site.file)) {
                file.hypothetical_range_to_original(
                    edge.site.range.start_byte,
                    edge.site.range.end_byte,
                )
                .ok_or_else(|| {
                    failure(
                        "incomplete_analysis",
                        format!(
                            "counterfactual Java reference range cannot map to original: {:?}",
                            edge.site
                        ),
                    )
                })?
            } else {
                (edge.site.range.start_byte, edge.site.range.end_byte)
            };
        sites.insert((edge.site.file.clone(), start, end));
    }
    Ok(sites)
}

fn refuse_unproven_override_group(
    java: &JavaAnalyzer,
    target: &CodeUnit,
) -> Result<(), RenameFailure> {
    if !target.is_function() {
        return Ok(());
    }
    let parent = java.parent_of(target);
    let candidates = java
        .inner
        .lookup_declarations_by_identifier(target.identifier())
        .into_iter()
        .filter(|candidate| {
            candidate != target && candidate.is_function() && java.parent_of(candidate) != parent
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(());
    }
    Err(failure(
        "incomplete_analysis",
        format!(
            "Java rename cannot establish the override relation for same-name declarations: {candidates:?}"
        ),
    ))
}

fn require_complete_proven(
    result: &EdgeDerivationResult,
    world: &str,
) -> Result<(), RenameFailure> {
    if result.completeness != EdgeCompleteness::Complete
        || result
            .edges
            .iter()
            .any(|edge| edge.proof != UsageProof::Proven)
    {
        return Err(failure(
            "incomplete_analysis",
            format!("{world} Java inverse evidence is incomplete or unproven: {result:?}"),
        ));
    }
    Ok(())
}

fn failure(kind: &'static str, message: impl Into<String>) -> RenameFailure {
    RenameFailure {
        kind,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::java::native_rename::*;

    #[test]
    fn counterfactual_ranges_map_qualified_imports_around_name_edits() {
        let original = "import client.Base;";
        let hypothetical = "import client.Renamed;";
        let old_start = original.find("Base").unwrap();
        let new_start = hypothetical.find("Renamed").unwrap();
        let contents = CounterfactualFile {
            hypothetical: hypothetical.to_owned(),
            edits: vec![RenameEdit {
                start_byte: old_start,
                end_byte: old_start + "Base".len(),
                new_text: "Renamed".to_owned(),
            }]
            .into_boxed_slice(),
        };
        assert_eq!(
            contents.hypothetical_range_to_original(0, hypothetical.len()),
            Some((0, original.len()))
        );
        assert_eq!(
            contents.hypothetical_range_to_original(new_start, new_start + "Renamed".len()),
            Some((old_start, old_start + "Base".len()))
        );
    }
}
