/// Explicit neutral rules for shared-algorithm tests using parsed fixture syntax.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod neutral_fixture {
    use super::*;
    pub use crate::resolution::solver_language_hooks::neutral_fixture::NeutralFakeCallApplicabilityAdapter;
    use brokk_bifrost_core::analyzer::Language;

    /// Overlay entries are leaked once per fixture so the engine's hook bridge can
    /// borrow a `'static` reference to each support, as it does for linked ones.
    type OverlayTable = [Option<&'static &'static dyn StoreLanguageSupport>;
        brokk_bifrost_core::analyzer::Language::ANALYZABLE.len()];

    fn leak_ref(
        support: &'static dyn StoreLanguageSupport,
    ) -> &'static &'static dyn StoreLanguageSupport {
        Box::leak(Box::new(support))
    }

    pub use brokk_bifrost_resolution_api::language_support::test_fixture::{
        NeutralFakeStoreLanguageSupport, precedence_fixture_supports,
    };

    /// Drops on the creating thread and restores the enclosing fixture's overlay.
    pub struct NeutralRulesFixture {
        _guard: brokk_bifrost_resolution_api::language_support::fixture_overlay::Guard,
    }

    /// Register only the fixture languages, without changing the linked table.
    pub fn neutral_rules_fixture(languages: &[Language]) -> NeutralRulesFixture {
        let mut table: OverlayTable = [None; Language::ANALYZABLE.len()];
        let precedence_supports = precedence_fixture_supports();
        for &language in languages {
            let index = language_index(language).expect("neutral fixture requires a language");
            table[index] = precedence_supports[index].map(leak_ref);
        }
        NeutralRulesFixture {
            _guard: brokk_bifrost_resolution_api::language_support::fixture_overlay::push(table),
        }
    }

    pub fn demand_installer_fixture(
        language: Language,
        support: &'static dyn StoreLanguageSupport,
    ) -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[language]);
        brokk_bifrost_resolution_api::language_support::fixture_overlay::set(
            language,
            leak_ref(support),
        );
        fixture
    }

    pub fn dependency_overlay_fixture(
        support: &'static dyn StoreLanguageSupport,
    ) -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[Language::Rust]);
        brokk_bifrost_resolution_api::language_support::fixture_overlay::set(
            Language::Rust,
            leak_ref(support),
        );
        fixture
    }

    pub fn support_ref(language: Language) -> Option<&'static &'static dyn StoreLanguageSupport> {
        brokk_bifrost_resolution_api::language_support::fixture_overlay::support_ref(language)
    }
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1() -> &'static StoreLanguageTable {
    static TABLE: std::sync::OnceLock<StoreLanguageTable> = std::sync::OnceLock::new();
    TABLE.get_or_init(neutral_fixture::precedence_fixture_supports)
}
