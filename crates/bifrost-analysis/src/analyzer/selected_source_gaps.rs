//! Selected source gaps shared by analysis consumers.

use super::ProjectFile;
use super::i_analyzer::IAnalyzer;
use super::languages::{
    DirectoryLinkConfigScanCancelled, DirectoryLinkConfigTargets, language_support,
    omission_covers_workspace_language, omission_is_language_wide_for_hiding_source,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::project::{
    WorkspaceFileOmission, WorkspaceFileOmissionReason, omission_may_hide_source,
};
use std::borrow::Cow;

/// `path` for a diagnostic message, keeping the message within the policy
/// report's prose limit: a valid nested path can approach the filesystem's
/// own limit. A longer path keeps its last part, which names the file, behind
/// an ellipsis, followed by a digest of the whole path, so two long paths that
/// share their last part still give distinct messages (policy reports
/// de-duplicate diagnostics by message). `withheld_rows_path` still carries
/// the whole path when attributed.
pub fn bounded_path_text(path: &str) -> std::borrow::Cow<'_, str> {
    const MAX_PATH_TEXT_BYTES: usize = 1_024;
    const _: () = assert!(
        2 * (MAX_PATH_TEXT_BYTES + 64) + 128
            < brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
    );
    if path.len() <= MAX_PATH_TEXT_BYTES {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut start = path.len() - MAX_PATH_TEXT_BYTES;
    while !path.is_char_boundary(start) {
        start += 1;
    }
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(path.as_bytes());
    let digest = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::borrow::Cow::Owned(format!("...{} (path sha256 {digest}...)", &path[start..]))
}

/// One source the query could not search. An admission refusal and a selected
/// path denial name the language that owns the source. A workspace listing
/// omission either names a path the listing withheld or may hide source of any
/// language at any path.
#[derive(Debug, Clone)]
pub struct RefusedSource {
    /// Workspace-relative path.
    pub path: String,
    pub file: ProjectFile,
    /// The refused blob, if available; a path-only denial or an omission never
    /// invents one.
    pub blob: Option<git2::Oid>,
    pub class: RefusedSourceClass,
    /// The language whose source this is; `None` when a listing omission may
    /// hide source of any language.
    pub owner: Option<Language>,
    /// The listing row behind this source, if any.
    omission: Option<WorkspaceFileOmission>,
    /// Whether this source can change rows of any file and must not name a
    /// withheld rows path: a root omission, or a path-bearing hiding omission
    /// whose subtree the listing supplied files under. Hidden descendants could
    /// then have supplied rows keyed under the omission, so it is not confined
    /// to its own path.
    unattributable: bool,
    /// Whether this known-path omission can change rows anywhere in a covering
    /// language: a build or adopted input, or a path beneath a directory link
    /// whose scoped probe may be reported absent (#20757).
    language_wide: bool,
    refusal: Cow<'static, str>,
    via_symlink_dir: Option<std::path::PathBuf>,
    extra_covered_languages: Vec<Language>,
}

/// The structured authority responsible for a source gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusedSourceClass {
    Content(brokk_bifrost_core::analyzer::query_batch::SourceAdmissionRefusalCode),
    PathEvidenceDenial,
    ListingOmission,
    UnpublishedSource,
}

impl RefusedSourceClass {
    /// Stable tag for answer identities.
    pub fn identity_tag(self) -> u8 {
        use brokk_bifrost_core::analyzer::query_batch::SourceAdmissionRefusalCode;
        match self {
            Self::Content(SourceAdmissionRefusalCode::Binary) => 0,
            Self::Content(SourceAdmissionRefusalCode::ProofRejected) => 1,
            Self::Content(SourceAdmissionRefusalCode::StructuralLine) => 2,
            Self::Content(SourceAdmissionRefusalCode::Budget) => 3,
            Self::PathEvidenceDenial => 4,
            Self::ListingOmission => 5,
            Self::UnpublishedSource => 6,
        }
    }
}

impl RefusedSource {
    pub fn via_symlink_dir(&self) -> Option<&std::path::Path> {
        self.via_symlink_dir.as_deref()
    }

    pub fn omission(&self) -> Option<&WorkspaceFileOmission> {
        self.omission.as_ref()
    }
    pub fn language_wide(&self) -> bool {
        self.language_wide
    }
    pub fn refusal(&self) -> &str {
        &self.refusal
    }

    /// Whether this omission covers every seed language and is not narrowed by
    /// a `where` scope: a root omission (empty path) or a path-bearing omission
    /// that may hide source anywhere under its path.
    pub fn covers_any_language(&self) -> bool {
        self.omission
            .as_ref()
            .is_some_and(|omission| omission_may_hide_source(omission.reason))
    }

    /// Whether this source can change rows of any file: it is never
    /// attributed, and difference withholding must fail closed for every file.
    ///
    /// A path-bearing hiding omission is attributable to its path only when
    /// the listing supplies no file strictly under it. Then no supplied row is
    /// keyed under D and hidden descendants have no rows. A root omission, or
    /// a path-bearing one with a supplied descendant, is unattributable.
    pub fn is_unattributable(&self) -> bool {
        self.unattributable
    }

    /// Whether no `where` or admitted scope narrows this source: an omission
    /// that may hide any language, or a language-wide build or adopted input.
    pub fn bypasses_path_scope(&self) -> bool {
        self.covers_any_language() || self.language_wide
    }

    /// The message this gap reports. An admission refusal keeps its cause, a
    /// known omitted path names the path, and a hiding omission names the
    /// reason and the path (or the workspace root) it did not account for.
    pub fn message(&self) -> String {
        if self.class == RefusedSourceClass::UnpublishedSource {
            return match self.owner {
                Some(owner) => format!(
                    "{owner:?} workspace source inventory is incomplete; some sources were not searched"
                ),
                None => "workspace source inventory is incomplete; some sources were not searched"
                    .to_owned(),
            };
        }
        match &self.omission {
            Some(omission) if self.covers_any_language() => {
                if omission.path.as_os_str().is_empty() {
                    format!(
                        "the workspace listing at the workspace root ({:?}) may hide sources of any language; some sources were not searched",
                        omission.reason
                    )
                } else {
                    format!(
                        "the workspace listing omitted {} ({:?}), which may hide sources of any language; some sources were not searched",
                        bounded_path_text(&self.path),
                        omission.reason
                    )
                }
            }
            Some(omission) => format!(
                "the workspace listing omitted {} ({:?}); it was not searched",
                bounded_path_text(&self.path),
                omission.reason
            ),
            None => format!(
                "source admission refused {} for {}; it was not searched",
                bounded_path_text(&self.path),
                self.refusal
            ),
        }
    }
}

/// The languages a refused source can cover for one seed.
pub enum RefusalCoverage {
    /// A listing omission that may hide source of any language at any path.
    AnyLanguage,
    /// The languages whose sources the omission hid, or the one language an
    /// admission refusal or path denial belongs to.
    Languages(Vec<Language>),
}

/// The workspace's refused source files, read once per plan.
pub fn refused_sources(analyzer: &dyn IAnalyzer) -> Vec<RefusedSource> {
    refused_sources_with_cancellation(analyzer, analyzer.active_query_cancellation().as_ref())
        .unwrap_or_else(|_| {
            refused_sources_inner(analyzer, None, true).expect("fallback cannot cancel")
        })
}

pub fn refused_sources_with_cancellation(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<Vec<RefusedSource>, DirectoryLinkConfigScanCancelled> {
    refused_sources_inner(analyzer, cancellation, false)
}

/// Render a refusal for path-scope matching without aliasing an exact path.
pub fn refused_source_scope_path(file: &ProjectFile) -> String {
    if let Some(exact) = brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path()) {
        return exact;
    }
    #[cfg(unix)]
    {
        use std::fmt::Write;
        let mut path = String::new();
        for chunk in file.rel_path().as_os_str().as_encoded_bytes().utf8_chunks() {
            path.push_str(&chunk.valid().replace("\\x", "\\x5cx"));
            for byte in chunk.invalid() {
                write!(&mut path, "\\x{byte:02x}").expect("writing to a String cannot fail");
            }
        }
        path
    }
    #[cfg(not(unix))]
    {
        brokk_bifrost_core::path_utils::rel_path_string(file)
    }
}

fn refused_sources_inner(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    force_all: bool,
) -> Result<Vec<RefusedSource>, DirectoryLinkConfigScanCancelled> {
    use brokk_bifrost_core::analyzer::query_batch::{
        KnownNonIndexedReason, SourceAdmissionRefusalCode,
    };
    let root = analyzer.project().root();
    let mut sources = analyzer
        .known_refused_sources()
        .into_iter()
        .filter_map(|(owner, refused)| {
            let KnownNonIndexedReason::SourceAdmissionRefused { code, blob_oid } =
                *refused.reason()
            else {
                unreachable!("known_refused_sources returns only admission refusals")
            };
            let refusal = match code {
                SourceAdmissionRefusalCode::Binary => return None,
                SourceAdmissionRefusalCode::StructuralLine => "an overlong structural line",
                SourceAdmissionRefusalCode::ProofRejected => "a rejected admission proof",
                SourceAdmissionRefusalCode::Budget => "a size budget",
            };
            let file = ProjectFile::new(root, refused.path());
            Some(RefusedSource {
                path: refused_source_scope_path(&file),
                file,
                blob: Some(blob_oid),
                class: RefusedSourceClass::Content(code),
                owner: Some(owner),
                omission: None,
                unattributable: false,
                language_wide: false,
                refusal: Cow::Borrowed(refusal),
                via_symlink_dir: None,
                extra_covered_languages: Vec::new(),
            })
        })
        .collect::<Vec<_>>();
    sources.extend(
        analyzer
            .selected_path_evidence_denials()
            .into_iter()
            .map(|(owner, file)| RefusedSource {
                path: refused_source_scope_path(&file),
                file,
                blob: None,
                class: RefusedSourceClass::PathEvidenceDenial,
                owner: Some(owner),
                omission: None,
                unattributable: false,
                language_wide: false,
                refusal: Cow::Borrowed("unavailable working-tree authority"),
                via_symlink_dir: None,
                extra_covered_languages: Vec::new(),
            }),
    );
    // A listing omission of a known path names the language that path
    // extensionally belongs to; an omission that may hide source anywhere has
    // no owner and covers every seed language.
    let present_languages = analyzer.languages();
    let listing_omissions = analyzer.workspace_listing_omissions();
    let mut extra_targets = std::collections::BTreeMap::new();
    if listing_omissions.hiding_source().any(|entry| {
        entry.omission.reason != WorkspaceFileOmissionReason::NotSelected
            && !omission_may_hide_source(entry.omission.reason)
            && entry.via_symlink_dir.is_some()
    }) {
        let mut js_ts_targets: Option<std::sync::Arc<DirectoryLinkConfigTargets>> = None;
        for language in present_languages.iter().copied() {
            if !force_all
                && (cancellation.is_some_and(|c| c.is_cancelled())
                    || analyzer
                        .active_query_cancellation()
                        .is_some_and(|c| c.is_cancelled()))
            {
                return Err(DirectoryLinkConfigScanCancelled);
            }
            let shared = matches!(language, Language::JavaScript | Language::TypeScript);
            let targets = if force_all {
                std::sync::Arc::new(DirectoryLinkConfigTargets::All)
            } else if shared && js_ts_targets.is_some() {
                std::sync::Arc::clone(js_ts_targets.as_ref().expect("checked"))
            } else if let Some(support) = language_support(language) {
                support.directory_link_config_targets(analyzer, cancellation)?
            } else {
                std::sync::Arc::new(DirectoryLinkConfigTargets::All)
            };
            if shared {
                js_ts_targets = Some(std::sync::Arc::clone(&targets));
            }
            extra_targets.insert(language, targets);
        }
    }
    sources.extend(
        listing_omissions
            .hiding_source()
            // A recorded scoped selection (`--sources`) is the caller's
            // declared domain: the listing's own `NotSelected` root row
            // describes files outside the workspace this run asked to build,
            // not sources it should have searched. Every real omission inside
            // the selection still fails closed (D1 ruling, #17169).
            .filter(|entry| entry.omission.reason != WorkspaceFileOmissionReason::NotSelected)
            .filter_map(|entry| {
                let omission = entry.omission.as_ref();
                let global = omission_may_hide_source(omission.reason);
                let language_wide = !global
                    && omission_is_language_wide_for_hiding_source(
                        omission,
                        entry.via_symlink_dir,
                        &present_languages,
                    );
                let unattributable = language_wide
                    || global
                        && (omission.path.as_os_str().is_empty()
                            || listing_omissions.supplies_descendant(&omission.path));
                debug_assert!(
                    !language_wide || unattributable,
                    "a language-wide source is unattributable"
                );
                let file = ProjectFile::new(root, &omission.path);
                let extra_covered_languages: Vec<_> = if !global && entry.via_symlink_dir.is_some()
                {
                    let path = brokk_bifrost_core::analyzer_owned_paths::normalize_relative(
                        &omission.path,
                    )
                    .map(|path| {
                        brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)
                    });
                    extra_targets
                        .iter()
                        .filter_map(|(language, targets)| {
                            let covered = match (targets.as_ref(), &path) {
                                (_, None) | (DirectoryLinkConfigTargets::All, _) => true,
                                (DirectoryLinkConfigTargets::Paths(paths), Some(path)) => {
                                    paths.contains(path)
                                }
                            };
                            covered.then_some(*language)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let owner = if global {
                    None
                } else {
                    let covered = source_omission_covered_languages(
                        &file,
                        omission,
                        entry.via_symlink_dir,
                        &present_languages,
                        &extra_covered_languages,
                    );
                    if covered.is_empty() {
                        return None;
                    }
                    Some(
                        first_covering_language(omission, &present_languages).unwrap_or(covered[0]),
                    )
                };
                Some(RefusedSource {
                    path: refused_source_scope_path(&file),
                    file,
                    blob: None,
                    class: RefusedSourceClass::ListingOmission,
                    owner,
                    omission: Some(omission.clone()),
                    unattributable,
                    language_wide,
                    via_symlink_dir: entry.via_symlink_dir.map(std::path::Path::to_path_buf),
                    extra_covered_languages,
                    refusal: if let Some(link) = entry.via_symlink_dir {
                        let link = refused_source_scope_path(&ProjectFile::new(root, link));
                        Cow::Owned(format!(
                            "an unsupplied path behind symlink directory `{}`",
                            bounded_path_text(&link)
                        ))
                    } else if global {
                        Cow::Borrowed("a listing omission that may hide source")
                    } else {
                        Cow::Borrowed("an unsupplied listing path")
                    },
                })
            }),
    );
    // A hiding omission comes first: it covers every language. A current
    // path-only denial then takes precedence over any historical blob refusal.
    sources.sort_by(|a, b| {
        (
            !a.covers_any_language(),
            &a.owner,
            &a.file,
            a.blob.is_some(),
        )
            .cmp(&(
                !b.covers_any_language(),
                &b.owner,
                &b.file,
                b.blob.is_some(),
            ))
    });
    sources.dedup_by(|a, b| {
        a.covers_any_language() == b.covers_any_language() && a.owner == b.owner && a.file == b.file
    });
    let mut seen_links = std::collections::BTreeSet::new();
    sources.retain(|source| {
        if !source.language_wide {
            return true;
        }
        let (Some(link), Some(omission)) = (&source.via_symlink_dir, &source.omission) else {
            return true;
        };
        let covered = source_omission_covered_languages(
            &source.file,
            omission,
            source.via_symlink_dir.as_deref(),
            &present_languages,
            &source.extra_covered_languages,
        );
        seen_links.insert((link.clone(), covered))
    });
    Ok(sources)
}

fn source_omission_covered_languages(
    file: &ProjectFile,
    omission: &WorkspaceFileOmission,
    via_symlink_dir: Option<&std::path::Path>,
    present_languages: &std::collections::BTreeSet<Language>,
    extra_covered_languages: &[Language],
) -> Vec<Language> {
    let direct: Vec<_> = Language::ANALYZABLE
        .iter()
        .copied()
        .filter(|language| {
            omission_covers_workspace_language(*language, omission, present_languages)
                || (via_symlink_dir.is_some()
                    && present_languages.contains(language)
                    && (extra_covered_languages.contains(language)
                        || language_support(*language).is_none_or(|support| {
                            support.directory_link_entry_requires_coverage(file)
                        })))
        })
        .collect();
    Language::ANALYZABLE
        .iter()
        .copied()
        .filter(|language| {
            direct.contains(language)
                || direct.iter().any(|direct| {
                    super::language_family::DiagnosticLanguageFamily::of_language(*direct)
                        .is_some_and(|family| family.languages().contains(language))
                })
        })
        .collect()
}

/// The language that gives a known-path omission its label: the extension's
/// language when its own rule covers the path, otherwise a present language
/// whose listing rule adopts it. `None` means no language covers the row, so
/// it is not a source gap.
fn first_covering_language(
    omission: &WorkspaceFileOmission,
    present_languages: &std::collections::BTreeSet<Language>,
) -> Option<Language> {
    let by_path = Language::from_path(&omission.path);
    if by_path != Language::None
        && omission_covers_workspace_language(by_path, omission, present_languages)
    {
        return Some(by_path);
    }
    Language::ANALYZABLE
        .iter()
        .copied()
        .find(|language| omission_covers_workspace_language(*language, omission, present_languages))
}

/// The languages `source` covers for the #13956 incoming-scope widening. A
/// known-path omission covers exactly the languages whose sources it hid, so a
/// Java seed can still be widened by a Kotlin omission through their shared
/// language family.
pub fn refused_source_coverage(
    source: &RefusedSource,
    selected_as: Language,
    present_languages: &std::collections::BTreeSet<Language>,
) -> RefusalCoverage {
    let Some(omission) = &source.omission else {
        return RefusalCoverage::Languages(vec![selected_as]);
    };
    if source.covers_any_language() {
        return RefusalCoverage::AnyLanguage;
    }
    RefusalCoverage::Languages(source_omission_covered_languages(
        &source.file,
        omission,
        source.via_symlink_dir.as_deref(),
        present_languages,
        &source.extra_covered_languages,
    ))
}

/// Whether a gap can hide a reverse edge to the target language.
pub fn covers_reverse_domain(
    source: &RefusedSource,
    target_language: Language,
    present_languages: &std::collections::BTreeSet<Language>,
) -> bool {
    let Some(family) =
        super::language_family::DiagnosticLanguageFamily::of_language(target_language)
    else {
        return false;
    };
    match refused_source_coverage(
        source,
        source.owner.unwrap_or(target_language),
        present_languages,
    ) {
        RefusalCoverage::AnyLanguage => true,
        RefusalCoverage::Languages(languages) => languages
            .into_iter()
            .any(|language| family.matches_language(language)),
    }
}

/// Inventory for reverse queries. This is the single read site for future
/// family-level fact receipts, including the empty set.
pub fn reverse_source_inventory(analyzer: &dyn IAnalyzer) -> Vec<RefusedSource> {
    reverse_source_inventory_with_cancellation(
        analyzer,
        analyzer.active_query_cancellation().as_ref(),
    )
    .unwrap_or_else(|_| {
        reverse_source_inventory_inner(analyzer, None, true).expect("fallback cannot cancel")
    })
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REVERSE_INVENTORY_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many reverse source inventory reads this thread started since the last
/// call, for a test that proves a question did no inventory work.
#[cfg(any(test, feature = "test-support"))]
pub fn take_reverse_source_inventory_reads_for_test() -> usize {
    REVERSE_INVENTORY_READS.with(|reads| reads.replace(0))
}

pub fn reverse_source_inventory_with_cancellation(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<Vec<RefusedSource>, DirectoryLinkConfigScanCancelled> {
    #[cfg(any(test, feature = "test-support"))]
    REVERSE_INVENTORY_READS.with(|reads| reads.set(reads.get() + 1));
    reverse_source_inventory_inner(analyzer, cancellation, false)
}

fn reverse_source_inventory_inner(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    force_all: bool,
) -> Result<Vec<RefusedSource>, DirectoryLinkConfigScanCancelled> {
    let mut sources = refused_sources_inner(analyzer, cancellation, force_all)?;
    sources.extend(
        analyzer
            .source_publication_incomplete_languages()
            .into_iter()
            .map(|owner| RefusedSource {
                path: String::new(),
                file: ProjectFile::new(analyzer.project().root(), std::path::Path::new("")),
                blob: None,
                class: RefusedSourceClass::UnpublishedSource,
                owner: Some(owner),
                omission: None,
                unattributable: true,
                language_wide: true,
                refusal: Cow::Borrowed("incomplete publication"),
                via_symlink_dir: None,
                extra_covered_languages: Vec::new(),
            }),
    );
    Ok(sources)
}

/// Record a content refusal's exact blob read. Path-only authority denials and
/// listing omissions have no reusable file evidence, so they make the capture
/// unattributed.
pub fn record_refused_source_read(analyzer: &dyn IAnalyzer, source: &RefusedSource) {
    // Only a capture needs the read; without one, nothing resolves the
    // file's parse variant (which may read a refused C# file again).
    if !super::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        return;
    }
    let Some(blob) = source.blob else {
        // A denied path or an omission has no current blob. It cannot certify a reusable File read.
        analyzer.record_unattributed_read();
        return;
    };
    let owner = source
        .owner
        .expect("a refused blob carries the language that refused it");
    let variant = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        analyzer.selected_parse_variant(&source.file)
    });
    match variant {
        Some(variant)
            if brokk_bifrost_core::path_utils::exact_rel_path_key(source.file.rel_path())
                .is_some() =>
        {
            analyzer.record_read(super::ReadKey::file(
                owner,
                source.path.clone(),
                blob,
                variant,
            ))
        }
        _ => analyzer.record_unattributed_read(),
    }
}

/// Whether a refused source falls within the selected language and path scope.
///
/// This is shared by RQL, policy, and tools so their source-gap scopes use the
/// same coverage rules.
pub fn refused_source_covers_scope(
    source: &RefusedSource,
    selected_as: Language,
    languages: &[Language],
    present_languages: &std::collections::BTreeSet<Language>,
    path_matches: impl Fn(&str) -> bool,
) -> bool {
    match source.omission() {
        None => {
            (languages.is_empty() || languages.contains(&selected_as))
                && (source.language_wide() || path_matches(&source.path))
        }
        Some(_) if source.covers_any_language() => true,
        Some(omission) => {
            (source.language_wide() || path_matches(&source.path))
                && if languages.is_empty() {
                    if source.via_symlink_dir().is_some() {
                        match refused_source_coverage(source, selected_as, present_languages) {
                            RefusalCoverage::AnyLanguage => true,
                            RefusalCoverage::Languages(covered) => !covered.is_empty(),
                        }
                    } else {
                        super::languages::omission_hides_workspace_source(
                            present_languages.iter().copied(),
                            omission,
                        )
                    }
                } else {
                    match refused_source_coverage(source, selected_as, present_languages) {
                        RefusalCoverage::AnyLanguage => true,
                        RefusalCoverage::Languages(covered) => {
                            languages.iter().any(|language| covered.contains(language))
                        }
                    }
                }
        }
    }
}

/// Return refused sources that fall within a path scope.
///
/// This includes content refusals, path evidence denials, workspace listing
/// omissions except `NotSelected`, and unpublished source inventories.
/// Ownerless omissions that can hide any language and language-wide inputs
/// bypass the path scope.
pub fn scoped_source_gaps(
    analyzer: &dyn IAnalyzer,
    path_matches: impl Fn(&str) -> bool,
) -> Vec<RefusedSource> {
    let sources = reverse_source_inventory(analyzer);
    if sources.is_empty() {
        return Vec::new();
    }
    let present_languages = analyzer.languages();
    sources
        .into_iter()
        .filter(|source| {
            refused_source_covers_scope(
                source,
                source.owner.unwrap_or(Language::None),
                &[],
                &present_languages,
                &path_matches,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    struct PublicationTestAnalyzer {
        project: TestProject,
    }

    impl CodeUnitIndex for PublicationTestAnalyzer {
        fn project(&self) -> &dyn super::super::Project {
            &self.project
        }

        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::Rust])
        }

        fn all_declarations(
            &self,
        ) -> Box<dyn Iterator<Item = brokk_bifrost_core::analyzer::model::CodeUnit> + '_> {
            Box::new(std::iter::empty())
        }

        fn search_definitions(
            &self,
            _pattern: &str,
            _auto_quote: bool,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            BTreeSet::new()
        }

        fn enclosing_code_unit(
            &self,
            _file: &ProjectFile,
            _range: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            None
        }

        fn enclosing_code_unit_for_lines(
            &self,
            _file: &ProjectFile,
            _start_line: usize,
            _end_line: usize,
        ) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            None
        }

        fn get_skeleton(
            &self,
            _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            None
        }

        fn get_skeleton_header(
            &self,
            _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> Option<String> {
            None
        }

        fn get_sources(
            &self,
            _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
            _include_comments: bool,
        ) -> BTreeSet<String> {
            BTreeSet::new()
        }
    }

    impl IAnalyzer for PublicationTestAnalyzer {
        fn is_access_expression(
            &self,
            _file: &ProjectFile,
            _start_byte: usize,
            _end_byte: usize,
        ) -> bool {
            false
        }

        fn source_publication_incomplete_languages(&self) -> Vec<Language> {
            vec![Language::Rust]
        }

        fn update_with_listing(
            &self,
            _changed_files: &BTreeSet<ProjectFile>,
            _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }

        fn update_all(&self) -> Self {
            unimplemented!()
        }

        fn find_nearest_declaration(
            &self,
            _file: &ProjectFile,
            _start_byte: usize,
            _end_byte: usize,
            _ident: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            None
        }
    }

    fn source(
        path: &str,
        owner: Option<Language>,
        omission: Option<WorkspaceFileOmission>,
        language_wide: bool,
    ) -> RefusedSource {
        let root = std::env::temp_dir().join("selected-source-gaps-test");
        RefusedSource {
            path: path.to_owned(),
            file: ProjectFile::new(root, Path::new(path)),
            blob: None,
            class: if omission.is_some() {
                RefusedSourceClass::ListingOmission
            } else {
                RefusedSourceClass::PathEvidenceDenial
            },
            owner,
            omission,
            unattributable: language_wide,
            language_wide,
            refusal: "test refusal".into(),
            via_symlink_dir: None,
            extra_covered_languages: Vec::new(),
        }
    }

    fn omission(path: &str, reason: WorkspaceFileOmissionReason) -> WorkspaceFileOmission {
        WorkspaceFileOmission {
            path: PathBuf::from(path),
            reason,
            link_target: None,
            bounded: None,
            directory_entries: None,
        }
    }

    #[test]
    fn known_path_refusals_follow_path_and_language_scope() {
        let mut source = source("src/Main.java", Some(Language::Java), None, false);
        let present = std::collections::BTreeSet::from([Language::Java]);
        for class in [
            RefusedSourceClass::PathEvidenceDenial,
            RefusedSourceClass::Content(
                brokk_bifrost_core::analyzer::query_batch::SourceAdmissionRefusalCode::Budget,
            ),
        ] {
            source.class = class;
            assert!(refused_source_covers_scope(
                &source,
                Language::Java,
                &[],
                &present,
                |_| true
            ));
            assert!(!refused_source_covers_scope(
                &source,
                Language::Java,
                &[],
                &present,
                |_| false
            ));
            assert!(!refused_source_covers_scope(
                &source,
                Language::Java,
                &[Language::Python],
                &present,
                |_| true
            ));
        }
    }

    #[test]
    fn ownerless_hiding_omissions_bypass_path_scope() {
        let source = source(
            "vendor",
            None,
            Some(omission(
                "vendor",
                WorkspaceFileOmissionReason::SymlinkToDirectory,
            )),
            false,
        );
        let present = std::collections::BTreeSet::from([Language::Java]);
        assert!(source.covers_any_language());
        assert!(refused_source_covers_scope(
            &source,
            Language::Java,
            &[Language::Python],
            &present,
            |_| false
        ));
    }

    #[test]
    fn language_wide_omissions_bypass_path_scope() {
        let source = source(
            "src/Main.java",
            Some(Language::Java),
            Some(omission(
                "src/Main.java",
                WorkspaceFileOmissionReason::NotSupplied,
            )),
            true,
        );
        let present = std::collections::BTreeSet::from([Language::Java]);
        assert!(refused_source_covers_scope(
            &source,
            Language::Java,
            &[],
            &present,
            |_| false
        ));
    }

    #[test]
    fn scoped_gaps_include_unpublished_source_inventories() {
        let project = TestProject::new(std::env::temp_dir(), Language::Rust);
        let analyzer = PublicationTestAnalyzer { project };
        let gaps = scoped_source_gaps(&analyzer, |_| false);
        assert!(gaps.iter().any(|source| {
            source.class == RefusedSourceClass::UnpublishedSource
                && source.owner == Some(Language::Rust)
        }));
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: scope matching preserves non-exact native refusal paths"
    )]
    fn non_exact_refusal_scope_paths_do_not_alias_exact_paths() {
        use std::os::unix::ffi::OsStringExt;
        let root = std::env::temp_dir().join("selected-source-gaps-test");
        let exact = ProjectFile::new(&root, "a/b.js");
        let root_bad = ProjectFile::new(&root, r"a\b.js");
        let nested_bad = ProjectFile::new(&root, r"src/a\b.js");
        let bytes = ProjectFile::new(
            &root,
            PathBuf::from(std::ffi::OsString::from_vec(b"src/bad\xff.js".to_vec())),
        );
        assert_eq!(refused_source_scope_path(&exact), "a/b.js");
        assert_eq!(refused_source_scope_path(&root_bad), r"a\b.js");
        assert_eq!(refused_source_scope_path(&nested_bad), r"src/a\b.js");
        assert_eq!(refused_source_scope_path(&bytes), r"src/bad\xff.js");
        let present = BTreeSet::from([Language::JavaScript]);
        let covered = |file: ProjectFile, matches: &dyn Fn(&str) -> bool| {
            let mut refusal = source("placeholder.js", Some(Language::JavaScript), None, false);
            refusal.path = refused_source_scope_path(&file);
            refusal.file = file;
            refused_source_covers_scope(&refusal, Language::JavaScript, &[], &present, matches)
        };
        assert!(!covered(root_bad.clone(), &|p| p == "a/b.js"));
        assert!(!covered(root_bad.clone(), &|p| p.starts_with("a/")));
        assert!(covered(root_bad.clone(), &|p| !p.contains('/')
            && p.ends_with(".js")));
        assert!(covered(root_bad, &|_| true));
        assert!(!covered(nested_bad.clone(), &|p| p == "src/a/b.js"));
        assert!(!covered(nested_bad.clone(), &|p| p.starts_with("src/a/")));
        assert!(covered(nested_bad, &|p| p.starts_with("src/")));
        assert!(!covered(bytes.clone(), &|p| p == "src/bad\u{fffd}.js"));
        assert!(covered(bytes, &|p| p.starts_with("src/")));
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: escaped invalid bytes cannot alias literal escape text"
    )]
    fn non_exact_refusal_scope_encoding_is_unambiguous() {
        use std::os::unix::ffi::OsStringExt;
        let root = std::env::temp_dir().join("selected-source-gaps-test");
        let literal = ProjectFile::new(&root, r"src/bad\xff.js");
        let invalid = ProjectFile::new(
            &root,
            PathBuf::from(std::ffi::OsString::from_vec(b"src/bad\xff.js".to_vec())),
        );
        let slash = ProjectFile::new(&root, "a/b.js");
        let backslash = ProjectFile::new(&root, r"a\b.js");
        assert_eq!(refused_source_scope_path(&literal), r"src/bad\x5cxff.js");
        assert_eq!(refused_source_scope_path(&invalid), r"src/bad\xff.js");
        assert_ne!(
            refused_source_scope_path(&literal),
            refused_source_scope_path(&invalid)
        );
        assert_eq!(
            refused_source_scope_path(&slash),
            brokk_bifrost_core::path_utils::rel_path_string(&slash)
        );
        assert_eq!(refused_source_scope_path(&backslash), r"a\b.js");
        assert_ne!(
            refused_source_scope_path(&slash),
            refused_source_scope_path(&backslash)
        );
        let present = BTreeSet::from([Language::JavaScript]);
        for file in [literal, invalid, slash, backslash] {
            let path = refused_source_scope_path(&file);
            for class in [
                RefusedSourceClass::PathEvidenceDenial,
                RefusedSourceClass::ListingOmission,
            ] {
                let omission = (class == RefusedSourceClass::ListingOmission).then(|| {
                    let mut row =
                        omission("placeholder.js", WorkspaceFileOmissionReason::NotSupplied);
                    row.path = file.rel_path().to_path_buf();
                    row
                });
                let mut entry = source(
                    "placeholder.js",
                    Some(Language::JavaScript),
                    omission,
                    false,
                );
                entry.class = class;
                entry.path = path.clone();
                entry.file = file.clone();
                assert!(refused_source_covers_scope(
                    &entry,
                    Language::JavaScript,
                    &[],
                    &present,
                    |candidate| candidate == path
                ));
            }
        }
    }
}
