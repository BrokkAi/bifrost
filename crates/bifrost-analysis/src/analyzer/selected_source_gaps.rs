//! Selected source gaps shared by analysis consumers.

use super::ProjectFile;
use super::i_analyzer::IAnalyzer;
use super::languages::{omission_covers_workspace_language, omission_is_language_wide_input};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::project::{
    WorkspaceFileOmission, WorkspaceFileOmissionReason, omission_may_hide_source,
};
use brokk_bifrost_core::path_utils::rel_path_string;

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
        MAX_PATH_TEXT_BYTES + 128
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
    /// Whether this known-path omission is a build or adopted input of a
    /// covering language rather than one of its source files, so it can change
    /// rows anywhere in that language: no `where` or admitted scope narrows it
    /// and it is unattributable.
    language_wide: bool,
    refusal: &'static str,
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
    pub fn omission(&self) -> Option<&WorkspaceFileOmission> {
        self.omission.as_ref()
    }
    pub fn language_wide(&self) -> bool {
        self.language_wide
    }
    pub fn refusal(&self) -> &'static str {
        self.refusal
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
                path: rel_path_string(&file),
                file,
                blob: Some(blob_oid),
                class: RefusedSourceClass::Content(code),
                owner: Some(owner),
                omission: None,
                unattributable: false,
                language_wide: false,
                refusal,
            })
        })
        .collect::<Vec<_>>();
    sources.extend(
        analyzer
            .selected_path_evidence_denials()
            .into_iter()
            .map(|(owner, file)| RefusedSource {
                path: rel_path_string(&file),
                file,
                blob: None,
                class: RefusedSourceClass::PathEvidenceDenial,
                owner: Some(owner),
                omission: None,
                unattributable: false,
                language_wide: false,
                refusal: "unavailable working-tree authority",
            }),
    );
    // A listing omission of a known path names the language that path
    // extensionally belongs to; an omission that may hide source anywhere has
    // no owner and covers every seed language.
    let present_languages = analyzer.languages();
    let listing_omissions = analyzer.workspace_listing_omissions();
    sources.extend(
        listing_omissions
            .hiding_source()
            // A recorded scoped selection (`--sources`) is the caller's
            // declared domain: the listing's own `NotSelected` root row
            // describes files outside the workspace this run asked to build,
            // not sources it should have searched. Every real omission inside
            // the selection still fails closed (D1 ruling, #17169).
            .filter(|omission| omission.reason != WorkspaceFileOmissionReason::NotSelected)
            .filter_map(|omission| {
                let global = omission_may_hide_source(omission.reason);
                let language_wide =
                    !global && omission_is_language_wide_input(omission, &present_languages);
                let unattributable = language_wide
                    || global
                        && (omission.path.as_os_str().is_empty()
                            || listing_omissions.supplies_descendant(&omission.path));
                let owner = if global {
                    None
                } else {
                    Some(first_covering_language(omission, &present_languages)?)
                };
                let file = ProjectFile::new(root, &omission.path);
                Some(RefusedSource {
                    path: rel_path_string(&file),
                    file,
                    blob: None,
                    class: RefusedSourceClass::ListingOmission,
                    owner,
                    omission: Some(omission.clone()),
                    unattributable,
                    language_wide,
                    refusal: if global {
                        "a listing omission that may hide source"
                    } else {
                        "an unsupplied listing path"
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
    sources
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
    RefusalCoverage::Languages(
        Language::ANALYZABLE
            .iter()
            .copied()
            .filter(|language| {
                omission_covers_workspace_language(*language, omission, present_languages)
            })
            .collect(),
    )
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
    let mut sources = refused_sources(analyzer);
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
                refusal: "incomplete publication",
            }),
    );
    sources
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
        Some(variant) => analyzer.record_read(super::ReadKey::file(
            owner,
            source.path.clone(),
            blob,
            variant,
        )),
        None => analyzer.record_unattributed_read(),
    }
}
