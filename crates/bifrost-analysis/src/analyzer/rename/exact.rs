//! Exact edits from one complete, proven native reference inventory.
//!
//! Capture proofs and selected-operation ownership stay with each language.
//! All sources and syntax state here belong to this bounded rename query.

use std::collections::BTreeMap;
use std::io;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;

use crate::analyzer::declaration_range::code_unit_declaration_name_range;
use crate::analyzer::structural::reference_edges::{
    EdgeCompleteness, EdgeDerivationResult, EdgeSite,
};
use crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use crate::analyzer::{CodeUnit, IAnalyzer, Project, ProjectFile, Range};
use brokk_bifrost_core::analyzer::usages::model::{ReferenceSpelling, UsageProof};

use super::{RenameEdit, RenameFileEdits, RenameResult};

/// Render incomplete native reference evidence without exposing process-local
/// identities or absolute workspace paths.
pub fn describe_incomplete_inventory(result: &EdgeDerivationResult) -> String {
    let reasons = match &result.completeness {
        EdgeCompleteness::Complete => "none".to_owned(),
        EdgeCompleteness::Incomplete { reasons } => format!("{reasons:?}"),
    };
    let mut edges: Vec<_> = result
        .edges
        .iter()
        .map(|edge| {
            format!(
                "{}:{}..{} -> {} ({:?})",
                rel_path_string(&edge.site.file),
                edge.site.range.start_byte,
                edge.site.range.end_byte,
                edge.target.fq_name(),
                edge.proof
            )
        })
        .collect();
    edges.sort();
    format!("reasons: {reasons}; references: [{}]", edges.join(", "))
}

pub struct RenameAssemblyLimits {
    pub max_usages: usize,
    pub max_files: usize,
}

pub struct AssembledExactRename {
    pub result: RenameResult,
    /// Includes admitted files whose references retain an alias spelling.
    pub sources: BTreeMap<ProjectFile, String>,
}

#[derive(Debug)]
pub enum ExactRenameEditIssue {
    Overlap,
    InexactReplacement(RenameEdit),
}

#[derive(Debug)]
pub enum RenameSourceIssue {
    ContentChanged,
    ParseFailed,
}

/// A checked coordinate segment for one edit in a counterfactual source.
/// Deltas are signed because replacements can grow or shrink the source.
pub struct RenameEditCoordinateSegment {
    /// Start of the replaced span in the original source.
    pub original_start: usize,
    /// End of the replaced span in the original source.
    pub original_end: usize,
    /// Start of the replacement span in the hypothetical source.
    pub hypothetical_start: usize,
    /// End of the replacement span in the hypothetical source.
    pub hypothetical_end: usize,
    /// Cumulative byte-length change before this edit.
    pub delta_before: i128,
    /// Cumulative byte-length change after this edit.
    pub delta_after: i128,
}

#[derive(Debug)]
pub struct RenameEditCoordinateError;

/// Lazily map sorted, non-overlapping original edits into hypothetical spans.
/// An arithmetic failure is yielded once and terminates the iterator.
pub struct RenameEditCoordinateSegments<'a> {
    edits: std::slice::Iter<'a, RenameEdit>,
    delta: i128,
    failed: bool,
}

impl<'a> RenameEditCoordinateSegments<'a> {
    #[track_caller]
    pub fn new(edits: &'a [RenameEdit]) -> Self {
        debug_assert!(
            edits.iter().all(|edit| edit.start_byte <= edit.end_byte),
            "rename edits have reversed ranges: {edits:?}"
        );
        Self {
            edits: edits.iter(),
            delta: 0,
            failed: false,
        }
    }
}

impl Iterator for RenameEditCoordinateSegments<'_> {
    type Item = Result<RenameEditCoordinateSegment, RenameEditCoordinateError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let edit = self.edits.next()?;
        let delta_before = self.delta;
        let checked = (|| {
            let original_start = edit.start_byte;
            let original_end = edit.end_byte;
            let hypothetical_start = usize::try_from(
                i128::try_from(original_start)
                    .ok()?
                    .checked_add(delta_before)?,
            )
            .ok()?;
            let hypothetical_end = hypothetical_start.checked_add(edit.new_text.len())?;
            let removed = i128::try_from(original_end.checked_sub(original_start)?).ok()?;
            let inserted = i128::try_from(edit.new_text.len()).ok()?;
            let delta_after = delta_before.checked_add(inserted.checked_sub(removed)?)?;
            Some(RenameEditCoordinateSegment {
                original_start,
                original_end,
                hypothetical_start,
                hypothetical_end,
                delta_before,
                delta_after,
            })
        })();
        match checked {
            Some(segment) => {
                self.delta = segment.delta_after;
                Some(Ok(segment))
            }
            None => {
                self.failed = true;
                Some(Err(RenameEditCoordinateError))
            }
        }
    }
}

/// Require the supplied source to match the selected native identity.
pub fn admit_selected_native_source(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    source: &str,
) -> Result<(), RenameSourceIssue> {
    if analyzer.source_matches_selected_native_content(file, source) {
        Ok(())
    } else {
        Err(RenameSourceIssue::ContentChanged)
    }
}

#[derive(Debug)]
pub enum RenameAssemblyIssue<'a> {
    IncompleteInventory(&'a EdgeDerivationResult),
    UnprovenInventory(&'a EdgeDerivationResult),
    TooManyUsages(usize),
    TooManyFiles,
    ReadSource(io::Error),
    Source {
        file: ProjectFile,
        issue: RenameSourceIssue,
    },
    MissingDeclarationName,
    MissingReferenceName(&'a EdgeSite),
    RangeOutsideSource {
        file: ProjectFile,
        range: Range,
    },
    DeclarationSpellingMismatch,
    Edit(ExactRenameEditIssue),
}

/// Language rules for one admitted source and one inverse reference site.
/// Hooks never traverse the inventory or assemble edits.
pub trait ExactRenameHooks {
    type FileState;

    fn admit_source(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Self::FileState, RenameSourceIssue>;

    fn reference_name_range(
        &self,
        _state: &Self::FileState,
        _source: &str,
        site: &EdgeSite,
        _target: &CodeUnit,
    ) -> Option<(usize, usize)> {
        Some((site.range.start_byte, site.range.end_byte))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_exact_rename<'a, H: ExactRenameHooks>(
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
    target: &CodeUnit,
    new_name: &str,
    inventory: &'a EdgeDerivationResult,
    limits: RenameAssemblyLimits,
    cancellation: &CancellationToken,
    hooks: &H,
) -> Result<Option<AssembledExactRename>, RenameAssemblyIssue<'a>> {
    if inventory.completeness != EdgeCompleteness::Complete {
        return Err(RenameAssemblyIssue::IncompleteInventory(inventory));
    }
    if inventory
        .edges
        .iter()
        .any(|edge| edge.proof != UsageProof::Proven)
    {
        return Err(RenameAssemblyIssue::UnprovenInventory(inventory));
    }
    if inventory.edges.len() > limits.max_usages {
        return Err(RenameAssemblyIssue::TooManyUsages(inventory.edges.len()));
    }
    // A convention reference's range spells some other token, never the
    // target's name, so it carries no editable name range. Refuse on the
    // recorded kind alone: anchor text can coincide with the member name
    // (a value named `apply` applied as `apply(0)`), which must not become
    // an edit.
    if let Some(edge) = inventory.edges.iter().find(|edge| {
        edge.site
            .site_kind
            .is_some_and(|kind| ReferenceSpelling::from_site_kind(kind).is_implied())
    }) {
        return Err(RenameAssemblyIssue::MissingReferenceName(&edge.site));
    }

    let mut files = BTreeMap::new();
    let admit =
        |files: &mut BTreeMap<_, _>, file: &ProjectFile| -> Result<(), RenameAssemblyIssue<'a>> {
            if files.contains_key(file) {
                return Ok(());
            }
            if files.len() >= limits.max_files {
                return Err(RenameAssemblyIssue::TooManyFiles);
            }
            let source = project
                .read_source(file)
                .map_err(RenameAssemblyIssue::ReadSource)?;
            let state =
                hooks
                    .admit_source(file, &source)
                    .map_err(|issue| RenameAssemblyIssue::Source {
                        file: file.clone(),
                        issue,
                    })?;
            files.insert(file.clone(), (source, state, Vec::<RenameEdit>::new()));
            Ok(())
        };
    admit(&mut files, target.source())?;
    let target_file = files
        .get(target.source())
        .expect("rename target was admitted");
    let declaration =
        code_unit_declaration_name_range(analyzer, target.source(), &target_file.0, target)
            .ok_or(RenameAssemblyIssue::MissingDeclarationName)?;

    let knowledge = crate::analyzer::languages::language_knowledge(
        crate::analyzer::usages::common::language_for_target(target),
    );
    for edge in &inventory.edges {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let file = &edge.site.file;
        admit(&mut files, file)?;
        let (source, state, edits) = files.get_mut(file).expect("rename source was admitted");
        let (start_byte, end_byte) = hooks
            .reference_name_range(state, source, &edge.site, target)
            .ok_or(RenameAssemblyIssue::MissingReferenceName(&edge.site))?;
        let spelling = source.get(start_byte..end_byte).ok_or_else(|| {
            RenameAssemblyIssue::RangeOutsideSource {
                file: file.clone(),
                range: edge.site.range,
            }
        })?;
        // Aliased references retain their independent spelling.
        if knowledge.map_or(spelling, |k| k.canonical_identifier(spelling)) == target.identifier() {
            edits.push(RenameEdit {
                start_byte,
                end_byte,
                new_text: new_name.to_owned(),
            });
        }
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let (source, _, edits) = files
        .get_mut(target.source())
        .expect("rename target was admitted");
    if source
        .get(declaration.start_byte..declaration.end_byte)
        .map(|text| knowledge.map_or(text, |k| k.canonical_identifier(text)))
        != Some(target.identifier())
    {
        return Err(RenameAssemblyIssue::DeclarationSpellingMismatch);
    }
    edits.push(RenameEdit {
        start_byte: declaration.start_byte,
        end_byte: declaration.end_byte,
        new_text: new_name.to_owned(),
    });

    let mut sources = BTreeMap::new();
    let mut rename_files = Vec::new();
    for (file, (source, _, mut edits)) in files {
        edits.sort_by_key(|edit| (edit.start_byte, edit.end_byte));
        // Go ordinary/test package variants retain an answer per candidate:
        // crates/bifrost-store/src/analyzer/store/resolution_operation/go_reverse_rows.rs:2474,3067
        // crates/bifrost-go-analysis/src/analyzer/go/selected_reverse.rs:1064 preserves those rows.
        // Dropping same-range edits is lossless: each replaces exactly the old
        // name with the same new name, so the edits are identical.
        edits.dedup_by(|dropped, kept| {
            let same_range =
                (dropped.start_byte, dropped.end_byte) == (kept.start_byte, kept.end_byte);
            if same_range {
                debug_assert_eq!(
                    (dropped.start_byte, dropped.end_byte, &dropped.new_text),
                    (kept.start_byte, kept.end_byte, &kept.new_text)
                );
            }
            same_range
        });
        check_exact_rename_edits(&source, &edits, target.identifier(), new_name, knowledge)
            .map_err(RenameAssemblyIssue::Edit)?;
        sources.insert(file.clone(), source);
        if !edits.is_empty() {
            rename_files.push(RenameFileEdits { file, edits });
        }
    }
    Ok(Some(AssembledExactRename {
        result: RenameResult {
            target: target.clone(),
            old_name: target.identifier().to_owned(),
            files: rename_files,
        },
        sources,
    }))
}

/// Validate ascending edits without modifying them. The caller owns sorting
/// and duplicate admission; Rust also uses this on its later safety reread.
pub fn check_exact_rename_edits(
    source: &str,
    edits: &[RenameEdit],
    old_name: &str,
    new_name: &str,
    knowledge: Option<&dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge>,
) -> Result<(), ExactRenameEditIssue> {
    if edits
        .windows(2)
        .any(|pair| pair[1].start_byte < pair[0].end_byte)
    {
        return Err(ExactRenameEditIssue::Overlap);
    }
    for edit in edits {
        if edit.new_text != new_name
            || source
                .get(edit.start_byte..edit.end_byte)
                .map(|text| knowledge.map_or(text, |k| k.canonical_identifier(text)))
                != Some(old_name)
        {
            return Err(ExactRenameEditIssue::InexactReplacement(edit.clone()));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub struct RenameAuthorityChanged;

pub fn check_rename_authority(
    project: &dyn Project,
    generation: u64,
    cancellation: &CancellationToken,
) -> Result<(), RenameAuthorityChanged> {
    if cancellation.is_cancelled() || project.analysis_generation() != generation {
        return Err(RenameAuthorityChanged);
    }
    Ok(())
}

#[cfg(test)]
mod convention_reference_rename_tests {
    use super::*;
    use crate::analyzer::structural::edges::{EdgeProvenance, OwnerRelation, SiteClass};
    use crate::analyzer::{
        CodeUnitIndex, CodeUnitType, DeclarationInfo, Language, SignatureMetadata, TestProject,
    };
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
    use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;
    use brokk_bifrost_store_api::reference_vocabulary::ReferenceEdgeRow;
    use std::collections::BTreeSet;

    struct NeverCalledHooks;

    impl ExactRenameHooks for NeverCalledHooks {
        type FileState = ();

        fn admit_source(
            &self,
            _file: &ProjectFile,
            _source: &str,
        ) -> Result<Self::FileState, RenameSourceIssue> {
            Ok(())
        }
    }

    struct RefusalAnalyzer {
        project: TestProject,
    }

    impl CodeUnitIndex for RefusalAnalyzer {
        fn project(&self) -> &dyn Project {
            &self.project
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Scala])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(std::iter::empty())
        }
        fn declarations(&self, _: &ProjectFile) -> BTreeSet<CodeUnit> {
            BTreeSet::new()
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            None
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            None
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
        fn signature_metadata(&self, _: &CodeUnit) -> Vec<SignatureMetadata> {
            Vec::new()
        }
    }

    impl IAnalyzer for RefusalAnalyzer {
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }
        fn update_all(&self) -> Self {
            unimplemented!()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            unimplemented!()
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<DeclarationInfo> {
            unimplemented!()
        }
    }

    fn edge_of(
        target: &CodeUnit,
        site_kind: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind>,
    ) -> ReferenceEdgeRow {
        ReferenceEdgeRow {
            dispatch_extensibility: None,
            site: EdgeSite {
                file: target.source().clone(),
                range: Range {
                    start_byte: 0,
                    end_byte: 5,
                    start_line: 1,
                    end_line: 1,
                },
                ast_id: None,
                enclosing: None,
                site_kind,
            },
            target: target.clone(),
            reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                None,
            ),
            proof: UsageProof::Proven,
            ambiguous_candidate: false,
            usage_kind: UsageHitKind::Reference,
            site_class: SiteClass::UseSite,
            owner_relation: OwnerRelation::External,
            provenance: EdgeProvenance::Inverse,
            generation: 0,
        }
    }

    #[test]
    fn convention_edge_is_refused_by_construction() {
        let root = tempfile::tempdir().expect("temp root");
        let project = TestProject::new(root.path().to_path_buf(), Language::Scala);
        let analyzer = RefusalAnalyzer {
            project: TestProject::new(root.path().to_path_buf(), Language::Scala),
        };
        let target = CodeUnit::new(
            ProjectFile::new(root.path(), "Main.scala"),
            CodeUnitType::Class,
            "p",
            "apply",
        );
        let limits = || RenameAssemblyLimits {
            max_usages: 10,
            max_files: 10,
        };
        let hooks = NeverCalledHooks;
        let cancellation = CancellationToken::new();

        // A hand-built convention edge (anchor text "apply" coincides with
        // the member name) is refused before any source is read or edited.
        let inventory = EdgeDerivationResult {
            edges: vec![edge_of(
                &target,
                Some(ResolutionSiteKind::ConventionReference),
            )],
            completeness: EdgeCompleteness::Complete,
            advisory_inactive_cfg_sites: Vec::new(),
            provenance: EdgeProvenance::Inverse,
            generation: 0,
        };
        let refused = assemble_exact_rename(
            &analyzer,
            &project,
            &target,
            "renamed",
            &inventory,
            limits(),
            &cancellation,
            &hooks,
        );
        assert!(
            matches!(
                refused,
                Err(RenameAssemblyIssue::MissingReferenceName(site)) if site.site_kind == Some(ResolutionSiteKind::ConventionReference)
            ),
            "convention edge must refuse with MissingReferenceName"
        );

        // The same edge without the convention flag passes the refusal scan
        // (and then fails later in this fake environment, on the missing
        // source file), proving the refusal keys on the flag, not the text.
        let ordinary = EdgeDerivationResult {
            edges: vec![edge_of(&target, None)],
            completeness: EdgeCompleteness::Complete,
            advisory_inactive_cfg_sites: Vec::new(),
            provenance: EdgeProvenance::Inverse,
            generation: 0,
        };
        let proceeded = assemble_exact_rename(
            &analyzer,
            &project,
            &target,
            "renamed",
            &ordinary,
            limits(),
            &cancellation,
            &hooks,
        );
        assert!(
            !matches!(
                &proceeded,
                Err(RenameAssemblyIssue::MissingReferenceName(site)) if site.site_kind == Some(ResolutionSiteKind::ConventionReference)
            ),
            "ordinary edge must not take the convention refusal"
        );
    }
}
