//! Language upper bound for a fully evidenced selected root set.

use std::collections::BTreeSet;

use crate::analyzer::structural::provider::StructuralFactProvider;
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use crate::cancellation::CancellationToken;

/// The same membership rule used by structural provider seed execution.
pub fn provider_accepts_selected_file(
    analyzer: &dyn IAnalyzer,
    provider: &dyn StructuralFactProvider,
    file: &ProjectFile,
) -> bool {
    let language = provider.structural_language();
    crate::analyzer::common::language_for_file(file) == language
        || provider.structural_claims_file(file)
        || (crate::analyzer::languages::analyzed_file_language(file) == language
            && analyzer.owns_source_file(file))
}

/// These paths need an embedding-discovery receipt, which no adapter
/// currently supplies. This is a categorical unavailability result, not a
/// claim about the producer language or the contents of the file.
#[doc(hidden)]
pub fn has_unsupported_reference_embedding(file: &ProjectFile) -> bool {
    let Some(extension) = file.rel_path().extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    Language::ANALYZABLE.iter().any(|language| {
        language
            .reference_only_sibling_extensions()
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}

/// Upper bound on the languages whose roots or embedding diagnostics can occur
/// in `selected`. A negative answer is usable only when every selected path is
/// a readable, unchanged indexed file and the generation's inventory and all
/// active include-driven claim derivations are complete. Otherwise return
/// `None`, including for a directory, absent file, unindexed template, source
/// refusal, or unavailable ownership evidence.
///
/// A reference-only template is unknown until an embedding-discovery receipt
/// exists, even if another provider happens to index that path.
pub fn selected_host_languages(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
) -> Option<BTreeSet<Language>> {
    selected_host_languages_with_limit(
        analyzer,
        selected,
        crate::analyzer::source_admission::MAX_SOURCE_BYTES,
        None,
        |_| {},
    )
}

/// Like [`selected_host_languages`], but abandons the proof as soon as this
/// request or its deadline is cancelled. `None` is not a negative proof; the
/// caller must check the token before taking any fallback path.
pub fn selected_host_languages_cancellable(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
    cancellation: &CancellationToken,
) -> Option<BTreeSet<Language>> {
    selected_host_languages_with_limit(
        analyzer,
        selected,
        crate::analyzer::source_admission::MAX_SOURCE_BYTES,
        Some(cancellation),
        |_| {},
    )
}

/// The caller has already observed a native producer row for this exact file
/// in this analyzer generation, or verified an admitted replay receipt and
/// proved that its native seed file is this file. This checks only retained
/// generation evidence: it does not check current project contents, read the
/// project, hash a file, or validate a row's receipt on the caller's behalf.
/// `None` means generation ownership, claims or embedding evidence is missing.
#[doc(hidden)]
pub fn selected_host_languages_for_pinned_row(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Option<BTreeSet<Language>> {
    selected_host_languages_from_generation(analyzer, std::slice::from_ref(file), true, None)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_host_languages_with_source_limit_for_test(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
    max_bytes: usize,
) -> Option<BTreeSet<Language>> {
    selected_host_languages_with_limit(analyzer, selected, max_bytes, None, |_| {})
}

/// Observe each completed selected snapshot to deterministically cancel a
/// certification in the middle of its batch.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_host_languages_with_probe_for_test(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
    cancellation: &CancellationToken,
    after_snapshot: impl FnMut(&ProjectFile),
) -> Option<BTreeSet<Language>> {
    selected_host_languages_with_limit(
        analyzer,
        selected,
        crate::analyzer::source_admission::MAX_SOURCE_BYTES,
        Some(cancellation),
        after_snapshot,
    )
}

fn selected_host_languages_with_limit(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
    max_bytes: usize,
    cancellation: Option<&CancellationToken>,
    mut after_snapshot: impl FnMut(&ProjectFile),
) -> Option<BTreeSet<Language>> {
    let languages =
        selected_host_languages_from_generation(analyzer, selected, false, cancellation)?;
    for file in selected {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let expected = analyzer.indexed_blob_oid(file)?;
        // Read through the project view rather than the host filesystem: it
        // may represent a pinned revision or an overlay. The bounded snapshot
        // preserves the raw blob OID even when the parser text decodes lossily.
        let snapshot = analyzer
            .project()
            .read_source_snapshot_limited(file, max_bytes)
            .ok()??;
        after_snapshot(file);
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if snapshot.oid() != expected {
            return None;
        }
        if analyzer.indexed_blob_oid(file) != Some(expected)
            || analyzer.selected_source_admission_refused(file.rel_path())?
        {
            return None;
        }
    }
    if selected_host_languages_from_generation(analyzer, selected, false, cancellation)?
        != languages
    {
        return None;
    }
    Some(languages)
}

fn selected_host_languages_from_generation(
    analyzer: &dyn IAnalyzer,
    selected: &[ProjectFile],
    pinned_only: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<BTreeSet<Language>> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    if selected.is_empty() {
        return Some(BTreeSet::new());
    }
    if !(if pinned_only {
        analyzer.selected_host_generation_complete()
    } else {
        analyzer.indexed_source_inventory_is_complete()
    }) {
        return None;
    }
    let active = analyzer.languages();
    let providers = analyzer.structural_fact_providers();
    if !analyzer.selected_claim_derivations_complete()? {
        return None;
    }

    let mut languages = BTreeSet::new();
    for file in selected {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        // A complete accounted inventory contains only indexed files and
        // recorded refusals. Looking up its selected OID and refusal is the
        // point equivalent of `indexed_source_files`, without resolving a
        // fresh live OID or enumerating the workspace.
        if analyzer.indexed_blob_oid(file).is_none()
            || !analyzer.owns_source_file(file)
            || analyzer.selected_source_admission_refused(file.rel_path())?
            || active
                .iter()
                .any(|language| analyzer.selected_path_evidence_denied(*language, file.rel_path()))
        {
            return None;
        }
        if has_unsupported_reference_embedding(file) {
            // No adapter currently supplies a completed embedding-discovery
            // receipt. Lexical hostability is not evidence that every
            // embedded language in these bytes was searched.
            return None;
        }
        let mut file_languages = BTreeSet::new();
        let native = crate::analyzer::common::language_for_file(file);
        if native != Language::None {
            file_languages.insert(native);
        }
        for provider in &providers {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let language = provider.structural_language();
            if provider_accepts_selected_file(analyzer, *provider, file) {
                file_languages.insert(language);
            }
        }
        if file_languages.is_empty() {
            return None;
        }
        languages.extend(file_languages);
    }
    (!cancellation.is_some_and(CancellationToken::is_cancelled)).then_some(languages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_only_hosts_cover_every_registered_embedding() {
        for (path, expected) in [
            ("view.erb", true),
            ("view.VUE", true),
            ("view.svelte", true),
            ("view.razor", true),
            ("view.cshtml", true),
            ("src/lib.rs", false),
        ] {
            assert_eq!(
                has_unsupported_reference_embedding(&ProjectFile::new(
                    brokk_bifrost_core::test_support::absolute_test_root("project"),
                    path
                )),
                expected,
                "{path}"
            );
        }
    }
}
