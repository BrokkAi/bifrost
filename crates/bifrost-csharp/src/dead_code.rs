//! The three C# predicates behind the dead-code bulk route.
//!
//! `CSharpDeadCodeBulk` (the `DeadCodeBulkProof` impl) stays in
//! `brokk-bifrost-analysis` because the SPI trait is analysis-owned; what
//! disqualifies a C# candidate is language knowledge and lives here.

use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::store_error::StoreError;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language};

pub fn csharp_constructor_candidate(index: &dyn CodeUnitIndex, candidate: &CodeUnit) -> bool {
    candidate.is_function()
        && index
            .parent_of(candidate)
            .is_some_and(|parent| candidate.identifier() == parent.identifier())
}

/// Whether any C# file of the selected view spells a `using static` or alias
/// `using` form, which the bulk dead-code edges do not resolve.
///
/// `Ok(true)` is a positive witness and routes conservatively whatever else
/// failed. `Ok(false)` means every listed C# file was read and none has the
/// form. A listing failure or an unreadable file leaves coverage incomplete,
/// and a clean answer from the files that did read would certify the rest by
/// silence.
pub fn csharp_unsafe_using_member_forms_present(
    index: &dyn CodeUnitIndex,
) -> Result<bool, QueryReadIncomplete> {
    let project = index.project();
    let files = project
        .analyzable_files(Language::CSharp)
        .map_err(|error| {
            QueryReadIncomplete::StoreFailure(StoreError::new(format!(
                "listing the C# files to scan for unsafe using forms failed: {error}"
            )))
        })?;
    // `analyzable_files` is sorted, so the reported file is deterministic.
    let mut unreadable = None;
    for file in files {
        match project.read_source(&file) {
            Ok(source) if csharp_source_has_unsafe_using_member_form(&source) => return Ok(true),
            Ok(_) => {}
            Err(_) => {
                unreadable.get_or_insert(file);
            }
        }
    }
    match unreadable {
        Some(file) => Err(QueryReadIncomplete::StructureUnavailable(file)),
        None => Ok(false),
    }
}

pub fn csharp_source_has_unsafe_using_member_form(source: &str) -> bool {
    static STATIC_USING_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?m)^\s*(?:global\s+)?using\s+static\b")
            .expect("valid csharp static using regex")
    });
    static ALIAS_USING_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?m)^\s*(?:global\s+)?using\s+[A-Za-z_][A-Za-z0-9_]*\s*=")
            .expect("valid csharp alias using regex")
    });
    STATIC_USING_RE.is_match(source) || ALIAS_USING_RE.is_match(source)
}
