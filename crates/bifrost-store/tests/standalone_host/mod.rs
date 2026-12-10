//! Host-assembly seams for store-only integration tests.
//!
//! The store and its resolution and semantic dependencies declare these as
//! link-time externs that the language registry defines. A store integration
//! test must not link analyzer implementations back into their store
//! dependency, so it supplies stand-ins instead. MSVC fails the link on every
//! undefined seam in an object file it loads, even when no test reaches it
//! (LNK2019), so each store-only test binary includes this module.

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge;
use brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks;
use brokk_bifrost_store::analyzer::store::StoreLanguageTable;

// Store-only fixtures do not request language hooks; fail if that boundary
// changes.
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1() -> &'static StoreLanguageTable {
    unreachable!("store-only fixtures do not request language hooks")
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    _language: Language,
) -> Option<&'static dyn SolverLanguageHooks> {
    None
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: Language,
) -> Option<&'static dyn LanguageKnowledge> {
    match language {
        Language::None => None,
        other => panic!("store-only fixtures register no language knowledge for {other:?}"),
    }
}
