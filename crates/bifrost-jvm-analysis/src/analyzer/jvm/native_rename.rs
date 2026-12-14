//! Test-support JVM rename from complete selected inverse evidence.
//!
//! Only selected proven edges authorize edits, and the same selected inverse
//! query checks the counterfactual world and actual peer-language inventory.
//! The counterfactual loop is language-neutral: exact edits come from the
//! shared `rename/exact.rs` assembly over per-language hooks
//! (`super::rename_hooks`), a hypothetical analyzer is built per language,
//! and original sites must equal mapped hypothetical sites -- that equality
//! is the fail-closed safety net and is kept exactly. PR1 wires only the
//! Java hooks; Kotlin (PR2) and Scala (PR3) dispatch here once their hooks
//! land, and until then fail closed as `unsupported`.

use super::rename_hooks::{CounterfactualFile, JavaRenameHooks, JvmRenameLanguageHooks, failure};
use super::reverse_hooks::jvm_reverse_hooks_for;
use super::selected_reverse::{JvmSelectedReverseOutcome, jvm_selected_inverse_for};

use brokk_bifrost_analysis::analyzer::rename::MAX_RENAME_IDENTIFIER_BYTES;
use brokk_bifrost_analysis::analyzer::rename::RenameFailure;
use brokk_bifrost_analysis::analyzer::rename::RenameResult;
use brokk_bifrost_analysis::analyzer::rename::exact::{
    AssembledExactRename, ExactRenameEditIssue, RenameAssemblyIssue, RenameAssemblyLimits,
    RenameSourceIssue, assemble_exact_rename, check_rename_authority,
    describe_incomplete_inventory,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_FILES;
use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_USAGES;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::usages::model::UsageProof;
use brokk_bifrost_core::cancellation::CancellationToken;
use std::collections::{BTreeMap, BTreeSet};

/// Native JVM rename provider, kept outside production dispatch.
/// Dispatches by declaration language; B7 registration shape.
pub struct JvmNativeRenameProvider;

/// Pre-cutover name for [`JvmNativeRenameProvider`]; existing tests and
/// re-exports still use it until the cutover completes. A concrete unit
/// struct (not a type alias) so the value constructor
/// `JavaNativeRenameProvider` keeps working for callers that box it.
pub struct JavaNativeRenameProvider;

impl brokk_bifrost_analysis::analyzer::rename::RenameProvider for JavaNativeRenameProvider {
    fn rename(
        &self,
        analyzer: &dyn IAnalyzer,
        project: &dyn Project,
        target: &CodeUnit,
        new_name: &str,
    ) -> Result<RenameResult, RenameFailure> {
        JvmNativeRenameProvider.rename(analyzer, project, target, new_name)
    }
}

impl brokk_bifrost_analysis::analyzer::rename::RenameProvider for JvmNativeRenameProvider {
    fn rename(
        &self,
        analyzer: &dyn IAnalyzer,
        project: &dyn Project,
        target: &CodeUnit,
        new_name: &str,
    ) -> Result<RenameResult, RenameFailure> {
        jvm_native_rename(
            analyzer,
            project,
            target,
            new_name,
            &CancellationToken::default(),
        )
    }
}

/// Test-support entry point: dispatch on the target's declaration
/// language. Java is wired in PR1; Kotlin/Scala fail closed until their
/// hooks land (PR2/PR3).
pub fn jvm_native_rename(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    target: &CodeUnit,
    new_name: &str,
    cancellation: &CancellationToken,
) -> Result<RenameResult, RenameFailure> {
    match target.source().declaration_language() {
        Language::Java => jvm_native_rename_with_hooks(
            &JavaRenameHooks(analyzer),
            analyzer,
            project,
            target,
            new_name,
            cancellation,
        ),
        language => match jvm_reverse_hooks_for(language) {
            Some(hooks) => Err(failure(
                "unsupported",
                format!("native {} rename is not wired yet", hooks.language_label()),
            )),
            None => Err(failure(
                "unsupported",
                "native JVM rename requires a JVM declaration",
            )),
        },
    }
}

/// Pre-cutover name for [`jvm_native_rename`]; existing tests still call
/// it until the cutover completes.
pub fn java_native_rename(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    target: &CodeUnit,
    new_name: &str,
    cancellation: &CancellationToken,
) -> Result<RenameResult, RenameFailure> {
    jvm_native_rename(analyzer, project, target, new_name, cancellation)
}

fn jvm_native_rename_with_hooks<H: JvmRenameLanguageHooks>(
    hooks: &H,
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    target: &CodeUnit,
    new_name: &str,
    cancellation: &CancellationToken,
) -> Result<RenameResult, RenameFailure> {
    use brokk_bifrost_analysis::analyzer::common::is_valid_rename_identifier;

    let label = hooks.language_label();
    let reverse_hooks = hooks.reverse_hooks();
    let target_analyzer = reverse_hooks.target_analyzer(analyzer).ok_or_else(|| {
        failure(
            "incomplete_analysis",
            format!("selected {label} analyzer is unavailable"),
        )
    })?;
    if target.source().declaration_language() != hooks.language() {
        return Err(failure(
            "unsupported",
            format!("native {label} rename requires a {label} declaration"),
        ));
    }
    if new_name.len() > MAX_RENAME_IDENTIFIER_BYTES
        || !is_valid_rename_identifier(hooks.language(), new_name)
    {
        return Err(failure(
            "invalid_name",
            format!("invalid {label} replacement identifier"),
        ));
    }
    if cancellation.is_cancelled() {
        return Err(failure(
            "cancelled",
            format!("native {label} rename was cancelled"),
        ));
    }

    let generation = project.analysis_generation();
    let inner = reverse_hooks.target_inner(target_analyzer).ok_or_else(|| {
        failure(
            "incomplete_analysis",
            format!("selected {label} analyzer is unavailable"),
        )
    })?;
    refuse_unproven_override_group(target_analyzer, inner, target, label)?;
    let original = match jvm_selected_inverse_for(target_analyzer, target, cancellation) {
        JvmSelectedReverseOutcome::Ready(answer) => answer,
        outcome => {
            return Err(failure(
                "incomplete_analysis",
                format!("native {label} inverse selection failed: {outcome:?}"),
            ));
        }
    };
    let assembled = assemble_exact_rename(
        target_analyzer,
        project,
        target,
        new_name,
        &original,
        RenameAssemblyLimits {
            max_usages: DEFAULT_MAX_USAGES,
            max_files: DEFAULT_MAX_FILES,
        },
        cancellation,
        hooks,
    )
    .map_err(|issue| rename_assembly_failure(issue, label))?
    .ok_or_else(|| failure("cancelled", format!("native {label} rename was cancelled")))?;
    let (result, counterfactual_files) = build_counterfactual_files(assembled);

    let hypothetical_analyzer =
        hooks.build_counterfactual_analyzer(target_analyzer, &counterfactual_files)?;
    hooks.ensure_counterfactual_ready(&*hypothetical_analyzer, cancellation)?;
    let original_parent = target_analyzer.parent_of(target);
    let hypothetical_target = find_counterfactual_target(
        &*hypothetical_analyzer,
        target,
        original_parent.as_ref(),
        new_name,
        label,
    )?;
    let hypothetical =
        match jvm_selected_inverse_for(&*hypothetical_analyzer, &hypothetical_target, cancellation)
        {
            JvmSelectedReverseOutcome::Ready(answer) => answer,
            outcome => {
                return Err(failure(
                    "incomplete_analysis",
                    format!("counterfactual {label} inverse selection failed: {outcome:?}"),
                ));
            }
        };
    require_complete_proven(&hypothetical, "counterfactual", label)?;
    let original_sites = inverse_site_positions(&original, None, label)?;
    let hypothetical_sites =
        inverse_site_positions(&hypothetical, Some(&counterfactual_files), label)?;
    if original_sites != hypothetical_sites {
        return Err(failure(
            "capture_or_rebinding",
            format!(
                "{label} rename changes selected binding sites: original={original_sites:?}, counterfactual={hypothetical_sites:?}"
            ),
        ));
    }
    if check_rename_authority(project, generation, cancellation).is_err() {
        return Err(failure(
            "incomplete_analysis",
            format!("native {label} rename was cancelled or selected generation changed"),
        ));
    }
    Ok(result)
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

fn rename_assembly_failure(issue: RenameAssemblyIssue<'_>, label: &str) -> RenameFailure {
    let message = match issue {
        RenameAssemblyIssue::IncompleteInventory(result)
        | RenameAssemblyIssue::UnprovenInventory(result) => {
            format!(
                "original {label} inverse evidence is incomplete or unproven: {}",
                describe_incomplete_inventory(result)
            )
        }
        RenameAssemblyIssue::TooManyUsages(count) => {
            return failure(
                "too_many_callsites",
                format!("native {label} rename exceeds the usage limit: {count}"),
            );
        }
        RenameAssemblyIssue::TooManyFiles => {
            return failure(
                "too_many_files",
                format!("native {label} rename exceeds the file limit"),
            );
        }
        RenameAssemblyIssue::ReadSource(error) => error.to_string(),
        RenameAssemblyIssue::Source {
            file,
            issue: RenameSourceIssue::ContentChanged,
        } => format!("native {label} rename source differs from selected content: {file}"),
        RenameAssemblyIssue::Source {
            file,
            issue: RenameSourceIssue::ParseFailed,
        } => format!("cannot parse selected {label} source: {file}"),
        RenameAssemblyIssue::MissingReferenceName(site) => format!(
            "selected {label} reference does not expose one structured target identifier: {site:?}"
        ),
        RenameAssemblyIssue::MissingDeclarationName => {
            format!("native {label} rename target has no structured declaration name")
        }
        RenameAssemblyIssue::RangeOutsideSource { file, range } => {
            format!("native {label} inverse range is outside {file}: {range:?}")
        }
        RenameAssemblyIssue::DeclarationSpellingMismatch => {
            format!("native {label} declaration range does not contain its structured identifier")
        }
        RenameAssemblyIssue::Edit(ExactRenameEditIssue::Overlap) => {
            format!("native {label} rename edits overlap")
        }
        RenameAssemblyIssue::Edit(ExactRenameEditIssue::InexactReplacement(edit)) => {
            format!("native {label} rename edit is not an exact identifier replacement: {edit:?}")
        }
    };
    failure("incomplete_analysis", message)
}

fn find_counterfactual_target(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    original_parent: Option<&CodeUnit>,
    new_name: &str,
    label: &str,
) -> Result<CodeUnit, RenameFailure> {
    let mut matches = analyzer
        .declarations(target.source())
        .into_iter()
        .filter(|candidate| {
            candidate.identifier() == new_name
                && candidate.kind() == target.kind()
                && candidate.signature() == target.signature()
                && analyzer.parent_of(candidate).as_ref() == original_parent
        })
        .collect::<Vec<_>>();
    matches.sort();
    matches.dedup();
    match matches.as_slice() {
        [candidate] => Ok(candidate.clone()),
        _ => Err(failure(
            "capture_or_rebinding",
            format!("counterfactual {label} target is absent or ambiguous: {matches:?}"),
        )),
    }
}

fn inverse_site_positions(
    result: &EdgeDerivationResult,
    counterfactual: Option<&BTreeMap<ProjectFile, CounterfactualFile>>,
    label: &str,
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
                            "counterfactual {label} reference range cannot map to original: {:?}",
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
    analyzer: &dyn IAnalyzer,
    inner: &TreeSitterAnalyzerCore,
    target: &CodeUnit,
    label: &str,
) -> Result<(), RenameFailure> {
    if !target.is_function() {
        return Ok(());
    }
    let parent = analyzer.parent_of(target);
    let candidates = inner
        .lookup_declarations_by_identifier(target.identifier())
        .into_iter()
        .filter(|candidate| {
            candidate != target
                && candidate.is_function()
                && analyzer.parent_of(candidate) != parent
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(());
    }
    Err(failure(
        "incomplete_analysis",
        format!(
            "{label} rename cannot establish the override relation for same-name declarations: {candidates:?}"
        ),
    ))
}

fn require_complete_proven(
    result: &EdgeDerivationResult,
    world: &str,
    label: &str,
) -> Result<(), RenameFailure> {
    if result.completeness != EdgeCompleteness::Complete
        || result
            .edges
            .iter()
            .any(|edge| edge.proof != UsageProof::Proven)
    {
        return Err(failure(
            "incomplete_analysis",
            format!("{world} {label} inverse evidence is incomplete or unproven: {result:?}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::native_rename::*;
    use brokk_bifrost_analysis::analyzer::rename::RenameEdit;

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
