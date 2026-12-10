//! Test link symbols for language-table consumers in the engine crate.

// The pinned-view fixture is the one language delegate a workspace build in
// this crate's unit tests can construct. `WorkspaceAnalyzer` builds delegates
// on spawned threads, where no thread-local fixture overlay exists, so the
// support must be in the linked table. `test_support::pinned_view_fixture`
// documents why it takes the Ruby slot and nothing else.
#[cfg(test)]
fn test_language_supports() -> Vec<&'static dyn crate::analyzer::languages::LanguageSupport> {
    vec![&crate::analyzer::test_support::pinned_view_fixture::FIXTURE_SUPPORT]
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1() -> &'static crate::analyzer::languages::LanguageTable {
    use crate::analyzer::languages::LanguageTable;
    static TABLE: std::sync::OnceLock<LanguageTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| LanguageTable::partial_for_tests(test_language_supports()))
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_store::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_store::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<
    &'static dyn brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks,
> {
    let _ = language;
    None
}
