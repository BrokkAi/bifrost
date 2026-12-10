#[cfg(test)]
mod tests {
    use brokk_bifrost_core::analyzer::Language;

    use super::super::rich_java_resolution_facts_for_test;
    use super::*;

    #[cfg(test)]
    #[test]
    fn remount_stops_at_a_deterministic_cancellation_checkpoint() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let artifact = crate::resolution::lower_resolution_facts_for_selection(
            BindingFragmentId::for_test(b"fragment-61"),
            crate::resolution::test_shared_names(),
            Language::Java,
            &rich_java_resolution_facts_for_test(),
        );
        let cancellation = CancellationToken::cancel_after_checks_for_test(17);

        assert!(
            artifact
                .remount(BindingFragmentId::for_test(b"fragment-62"), &cancellation)
                .is_none()
        );
        assert!(cancellation.is_cancelled());
    }
}