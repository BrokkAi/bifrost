use brokk_bifrost_semantic::analyzer::semantic::derivation::BaseInputs;
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
};
use brokk_bifrost_store_api::reader_binding::ReaderBinding;

use super::authority::AnalyzerAuthority;
use crate::analyzer::{IAnalyzer, Language};

/// Verify raw head identities and exact selected-source membership. Raw file
/// and model reads use the bound analyzer's project view. Source membership
/// borrows its matching selected frame or a quiet published-main inventory;
/// it never hydrates missing source to verify an old receipt.
pub struct VerifyHeadIdentityBaseInputs;

/// The read kinds this verifier decides exactly. Every other recorded read is
/// refused, so an entry that made one recomputes. In particular retained
/// dependency-discovery evidence is refused here: its host publication is not
/// part of the bound reader's base inputs.
fn verifiable(read: &ReadKey) -> bool {
    matches!(
        read,
        ReadKey::Models(_)
            | ReadKey::File { .. }
            | ReadKey::PathAbsent { .. }
            | ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::SelectedSourceMembership
                        | WorkspaceFactFamily::WorkspaceMetadata,
                    ..
                },
                ..
            }
    )
}

/// Whether `rel_path` still resolves, in `language`, to the blob and parse
/// variant the recording read. The blob is the live one, as the read recorded
/// it: the project's file snapshot, so a live edit counts, not the blob the
/// analyzer indexed. This differs on purpose from
/// `read_verification`, which prefers the blob the head analyzes for a path
/// in its diff set: a kept call-site entry is reused within a warm process
/// against whatever text the request now sees, so the live snapshot decides.
fn file_unchanged(
    analyzer: &dyn IAnalyzer,
    language: Language,
    rel_path: &str,
    blob: git2::Oid,
    parse_variant: brokk_bifrost_core::gitblob::ParseVariant,
) -> bool {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        if analyzer.selected_path_evidence_denied(language, std::path::Path::new(rel_path)) {
            return false;
        }
        let project = analyzer.project_for_language(language);
        let Some(file) = project.file_by_rel_path(std::path::Path::new(rel_path)) else {
            return false;
        };
        crate::analyzer::store::WorkspaceConfigurationInput::may_record_file_read(language, &file)
            && project
                .read_file_snapshot(&file)
                .is_ok_and(|snapshot| snapshot.oid() == blob)
            && analyzer.selected_parse_variant(&file) == Some(parse_variant)
    })
}

/// Whether an untagged `file`/`path_absent` receipt for a native manifest path
/// cannot be proved against the head's authority.
///
/// A project whose build authority is a full provider different from its
/// selected view recorded such a path through the provider and verified it
/// through the selection before #16984. Nothing in the untagged key says which
/// view answered, and the two can disagree (a manifest outside `--sources`),
/// so the receipt is treated as changed and its entry recomputes. A project
/// whose build authority is its own selected view is unambiguous and keeps the
/// old verdict.
pub fn untagged_metadata_receipt_is_ambiguous(
    analyzer: &dyn IAnalyzer,
    language: Language,
    rel_path: &str,
) -> bool {
    matches!(
        analyzer.project().build_authority(),
        brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Full { .. }
    ) && crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput::is_native_input(
        language,
        std::path::Path::new(rel_path),
    )
}

impl BaseInputs<ReaderBinding, AnalyzerAuthority> for VerifyHeadIdentityBaseInputs {
    fn unchanged(
        &self,
        read: &ReadKey,
        _: &ReaderBinding,
        _: &ReaderBinding,
        _: &AnalyzerAuthority,
    ) -> bool {
        match read {
            ReadKey::Models(recorded) => super::with_current_analyzer(|analyzer| {
                crate::analyzer::i_analyzer::current_model_set_read_digest(analyzer)
                    == Some(*recorded)
            }),
            ReadKey::File {
                language,
                rel_path,
                blob,
                parse_variant,
            } => super::with_current_analyzer(|analyzer| {
                !untagged_metadata_receipt_is_ambiguous(analyzer, *language, rel_path)
                    && file_unchanged(analyzer, *language, rel_path, *blob, *parse_variant)
            }),
            ReadKey::PathAbsent { language, rel_path } => {
                super::with_current_analyzer(|analyzer| {
                    // No memo: this verifier has no pass to scope one to, so
                    // every receipt pays for its own probes.
                    crate::analyzer::read_verification::prove_path_absent(
                        analyzer,
                        *language,
                        rel_path,
                        || None,
                        None,
                    )
                    .is_ok()
                })
            }
            ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question:
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::SelectedSourceMembership,
                        language,
                        subject: FactSubject::File { rel_path },
                    },
                digest,
            } => super::with_current_analyzer(|analyzer| {
                crate::analyzer::languages::selected_source_membership_support(*language)
                    .and_then(|support| support.replay(analyzer, rel_path))
                    == Some(*digest)
            }),
            ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question:
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::WorkspaceMetadata,
                        language,
                        subject: FactSubject::File { rel_path },
                    },
                digest,
            } => super::with_current_analyzer(|analyzer| {
                crate::analyzer::workspace_authority::metadata_path_digest(
                    analyzer, *language, rel_path,
                ) == Some(*digest)
            }),
            ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question:
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::SelectedDependencyEvidence,
                        language,
                        subject: FactSubject::Whole,
                    },
                digest,
            } => super::with_current_analyzer(|analyzer| {
                let Some(snapshots) = analyzer.request_workspace_snapshots_for_reads() else {
                    return false;
                };
                super::try_with_bound_inventory(|inventory| {
                    if !inventory.languages().is_ok_and(|languages| {
                        languages.iter().any(|selected| {
                            selected.semantic_language() == *language
                                && snapshots
                                    .values()
                                    .any(|snapshot| snapshot == &selected.snapshot_id())
                        }) && languages.iter().all(|selected| {
                            snapshots
                                .values()
                                .any(|snapshot| snapshot == &selected.snapshot_id())
                        })
                    }) || !super::binding_remains_current()
                    {
                        return false;
                    }
                    let Some(store) = analyzer.analyzer_store_for_reads() else {
                        return false;
                    };
                    if inventory.store_identity()
                        != std::sync::Arc::as_ptr(store) as *const () as usize
                    {
                        return false;
                    }
                    let answer = inventory
                        .selected_dependency_evidence_digest(*language)
                        .ok()
                        .flatten();
                    answer == Some(*digest)
                        && analyzer.request_workspace_snapshots_for_reads().as_ref()
                            == Some(&snapshots)
                        && super::binding_remains_current()
                })
                .unwrap_or(false)
            }),
            ReadKey::Index { .. }
            | ReadKey::Lookup { .. }
            | ReadKey::Artifact { .. }
            | ReadKey::Scope { .. }
            | ReadKey::Policy { .. }
            | ReadKey::Configuration(..)
            | ReadKey::Epoch(..) => false,
        }
    }

    /// The reads `unchanged` decides from main state alone (the active model
    /// set, a file's indexed blob) verify here too. Every other read is
    /// refused, so this never accepts what `unchanged` refuses.
    fn unchanged_without_stage(
        &self,
        read: &ReadKey,
        since: &ReaderBinding,
        at: &ReaderBinding,
        authority: &AnalyzerAuthority,
    ) -> bool {
        verifiable(read) && self.unchanged(read, since, at, authority)
    }
}
