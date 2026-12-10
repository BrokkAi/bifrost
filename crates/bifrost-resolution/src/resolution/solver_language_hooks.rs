//! Solver-owned applicability registration, separate from language API policy.
use super::fact_resolution::call_applicability::CallApplicabilityAdapter;
use brokk_bifrost_core::analyzer::Language;

pub trait SolverLanguageHooks: Send + Sync {
    fn call_applicability_adapter(&self) -> Option<&'static dyn CallApplicabilityAdapter>;
}

unsafe extern "Rust" {
    safe fn __brokk_bifrost_solver_language_hooks_v1(
        language: Language,
    ) -> Option<&'static dyn SolverLanguageHooks>;
}

pub fn solver_language_hooks(language: Language) -> Option<&'static dyn SolverLanguageHooks> {
    super::language_hooks::language_hooks_for_hook(language, "call_applicability_adapter")?;
    #[cfg(any(test, feature = "test-support"))]
    if let Some(hooks) = neutral_fixture::overlay(language) {
        return Some(hooks);
    }
    #[cfg(any(test, feature = "test-support"))]
    if crate::language_support::neutral_fixture::support_ref(language).is_some() {
        return Some(neutral_fixture::fixture_hooks(language));
    }
    __brokk_bifrost_solver_language_hooks_v1(language)
}

#[cfg(test)]
mod test_registry {
    use super::*;
    #[unsafe(no_mangle)]
    fn __brokk_bifrost_solver_language_hooks_v1(
        language: Language,
    ) -> Option<&'static dyn SolverLanguageHooks> {
        (language != Language::None).then(|| neutral_fixture::fixture_hooks(language) as _)
    }
}

/// Explicit neutral rules for shared-algorithm tests using parsed fixture
/// syntax. A fixture overlay answers before the linked registry, on the
/// creating thread only.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod neutral_fixture {
    use super::*;
    use crate::language_support::StoreLanguageSupport;
    use crate::resolution::CallApplicabilityAdapter;
    use crate::resolution::ExternalOwnerLanguage;
    use crate::resolution::fact_resolution::call_applicability::{
        ImplicitReceiverLookup, ImplicitReceiverScopeKind, MappingAssessment, map_call_shape,
    };
    use crate::resolution::precedence::*;
    #[cfg(test)]
    use crate::resolution::selected_type_reads::{
        SelectedReceiverStepRequest, SelectedReceiverStepSource,
    };
    use crate::resolution::typed_fact_lowering::{
        LoweredCallApplicabilityObligation, LoweredCallableSignatureProperty,
    };
    use std::cell::RefCell;

    pub struct NeutralFakeCallApplicabilityAdapter;
    impl CallApplicabilityAdapter for NeutralFakeCallApplicabilityAdapter {
        fn map_arguments(
            &self,
            call: &LoweredCallApplicabilityObligation,
            signature: &LoweredCallableSignatureProperty,
        ) -> MappingAssessment {
            map_call_shape(call, signature, false, false,
                brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason::ArityBelowRequired)
        }
    }

    #[cfg(test)]
    pub struct KotlinImplicitFixtureAdapter;
    #[cfg(test)]
    impl CallApplicabilityAdapter for KotlinImplicitFixtureAdapter {
        fn map_arguments(
            &self,
            call: &LoweredCallApplicabilityObligation,
            signature: &LoweredCallableSignatureProperty,
        ) -> MappingAssessment {
            NeutralFakeCallApplicabilityAdapter.map_arguments(call, signature)
        }

        fn implicit_receiver_lookup(&self) -> Option<ImplicitReceiverLookup> {
            Some(ImplicitReceiverLookup::FirstApplicable)
        }

        fn implicit_receiver_value_lookup(&self) -> bool {
            true
        }

        fn implicit_receiver_scope_kind(
            &self,
            kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind,
        ) -> Option<ImplicitReceiverScopeKind> {
            use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind;
            match kind {
                ResolutionScopeKind::TypeBody => Some(ImplicitReceiverScopeKind::Dispatch),
                ResolutionScopeKind::Executable => Some(ImplicitReceiverScopeKind::Extension),
                _ => None,
            }
        }
    }

    #[cfg(test)]
    pub struct DischargingCallApplicabilityAdapter;
    #[cfg(test)]
    impl CallApplicabilityAdapter for DischargingCallApplicabilityAdapter {
        fn discharges_known_head_external_arguments(&self) -> bool {
            true
        }

        fn map_arguments(
            &self,
            call: &LoweredCallApplicabilityObligation,
            signature: &LoweredCallableSignatureProperty,
        ) -> MappingAssessment {
            NeutralFakeCallApplicabilityAdapter.map_arguments(call, signature)
        }
    }

    /// Default hooks over explicit precedence tables and call adapter, as the
    /// store's neutral fake language support reports them.
    pub struct NeutralFakeHooks {
        precedence: &'static dyn PrecedenceRules,
        owner_language: Option<ExternalOwnerLanguage>,
        adapter: &'static dyn CallApplicabilityAdapter,
        direct_type_shapes_and_exact_links: bool,
        #[cfg(test)]
        model_context_probe: Option<bool>,
    }

    impl StoreLanguageSupport for NeutralFakeHooks {
        fn precedence_rules(&self) -> &'static dyn PrecedenceRules {
            self.precedence
        }

        fn supports_direct_type_shapes(&self) -> bool {
            self.direct_type_shapes_and_exact_links
        }

        fn supports_exact_type_argument_links(&self) -> bool {
            self.direct_type_shapes_and_exact_links
        }

        fn model_callable_owner_language(&self) -> Option<ExternalOwnerLanguage> {
            self.owner_language
        }

        #[cfg(test)]
        fn selected_receiver_model_members(
            &self,
            _request: SelectedReceiverStepRequest<'_>,
            site: crate::resolution::FactReferenceSiteMetadata,
            context: Option<&crate::resolution::selected_type_reads::SelectedLanguageCallContext>,
            _source: &mut dyn SelectedReceiverStepSource,
        ) -> brokk_bifrost_store_api::error::Result<
            crate::resolution::selected_type_reads::SelectedReceiverModelMemberRead,
        > {
            use crate::resolution::selected_type_reads::{
                SelectedLanguageCallContext, SelectedReceiverModelMemberRead,
            };
            match self.model_context_probe {
                None => return Ok(SelectedReceiverModelMemberRead::NotApplicable),
                Some(true) if context.is_none() => {
                    return Ok(SelectedReceiverModelMemberRead::PendingCallContext(site));
                }
                Some(true) => assert_eq!(context, Some(&SelectedLanguageCallContext::Unknown)),
                Some(false) => assert!(context.is_none()),
            }
            MODEL_CONTEXT_PROBES.with(|count| count.set(count.get() + 1));
            Ok(SelectedReceiverModelMemberRead::Incomplete)
        }
    }

    impl SolverLanguageHooks for NeutralFakeHooks {
        fn call_applicability_adapter(&self) -> Option<&'static dyn CallApplicabilityAdapter> {
            Some(self.adapter)
        }
    }

    const fn hooks(
        precedence: &'static dyn PrecedenceRules,
        owner_language: Option<ExternalOwnerLanguage>,
        adapter: &'static dyn CallApplicabilityAdapter,
    ) -> NeutralFakeHooks {
        NeutralFakeHooks {
            precedence,
            owner_language,
            adapter,
            direct_type_shapes_and_exact_links: false,
            #[cfg(test)]
            model_context_probe: None,
        }
    }

    static NEUTRAL_ADAPTER: NeutralFakeCallApplicabilityAdapter =
        NeutralFakeCallApplicabilityAdapter;
    static DEFAULT: NeutralFakeHooks = hooks(&DefaultPrecedenceRules, None, &NEUTRAL_ADAPTER);
    static JAVA: NeutralFakeHooks = hooks(JAVA_PRECEDENCE_RULES, None, &NEUTRAL_ADAPTER);
    static KOTLIN: NeutralFakeHooks = hooks(KOTLIN_PRECEDENCE_RULES, None, &NEUTRAL_ADAPTER);
    static SCALA: NeutralFakeHooks = hooks(SCALA_PRECEDENCE_RULES, None, &NEUTRAL_ADAPTER);
    static RUST: NeutralFakeHooks = hooks(&RustPrecedenceRules, None, &NEUTRAL_ADAPTER);
    static CSHARP: NeutralFakeHooks = hooks(CSHARP_PRECEDENCE_RULES, None, &NEUTRAL_ADAPTER);
    static GO: NeutralFakeHooks = hooks(
        &GoPrecedenceRules,
        Some(ExternalOwnerLanguage::Go),
        &NEUTRAL_ADAPTER,
    );

    type OverlayTable = Vec<(Language, &'static NeutralFakeHooks)>;

    thread_local! {
        static OVERLAYS: RefCell<Vec<OverlayTable>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn fixture_hooks(language: Language) -> &'static NeutralFakeHooks {
        match language {
            Language::Java => &JAVA,
            Language::Kotlin => &KOTLIN,
            Language::Scala => &SCALA,
            Language::Rust => &RUST,
            Language::Go => &GO,
            Language::CSharp => &CSHARP,
            Language::None => panic!("neutral fixture requires a language"),
            _ => &DEFAULT,
        }
    }

    /// Drops on the creating thread and restores the enclosing fixture's overlay.
    pub struct NeutralRulesFixture {
        depth: usize,
        _api_guard:
            brokk_bifrost_resolution_api::resolution::language_hooks::fixture_overlay::Guard,
        _thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    /// Register only the fixture languages, without changing the linked table.
    pub fn neutral_rules_fixture(languages: &[Language]) -> NeutralRulesFixture {
        let table = languages
            .iter()
            .map(|&language| (language, fixture_hooks(language)))
            .collect();
        push(table)
    }

    fn push(table: OverlayTable) -> NeutralRulesFixture {
        let api_table = table
            .iter()
            .map(|&(language, hooks)| (language, hooks as &'static dyn StoreLanguageSupport))
            .collect();
        let api_guard =
            brokk_bifrost_resolution_api::resolution::language_hooks::fixture_overlay::push(
                api_table,
            );
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(table);
            overlays.len()
        });
        NeutralRulesFixture {
            depth,
            _api_guard: api_guard,
            _thread: std::marker::PhantomData,
        }
    }

    /// One fixture language answering with the given static hooks.
    #[cfg(test)]
    fn single(language: Language, hooks: &'static NeutralFakeHooks) -> NeutralRulesFixture {
        push(vec![(language, hooks)])
    }

    #[cfg(test)]
    pub fn kotlin_implicit_rules_fixture() -> NeutralRulesFixture {
        static ADAPTER: KotlinImplicitFixtureAdapter = KotlinImplicitFixtureAdapter;
        static SUPPORT: NeutralFakeHooks = hooks(KOTLIN_PRECEDENCE_RULES, None, &ADAPTER);
        single(Language::Kotlin, &SUPPORT)
    }

    #[cfg(test)]
    pub fn discharging_java_rules_fixture() -> NeutralRulesFixture {
        static ADAPTER: DischargingCallApplicabilityAdapter = DischargingCallApplicabilityAdapter;
        static SUPPORT: NeutralFakeHooks = hooks(JAVA_PRECEDENCE_RULES, None, &ADAPTER);
        single(Language::Java, &SUPPORT)
    }

    /// Java rules plus the two hooks the Java analyzer enables for projected shapes.
    #[cfg(test)]
    pub fn exact_type_links_java_rules_fixture() -> NeutralRulesFixture {
        static SUPPORT: NeutralFakeHooks = NeutralFakeHooks {
            precedence: JAVA_PRECEDENCE_RULES,
            owner_language: None,
            adapter: &NEUTRAL_ADAPTER,
            direct_type_shapes_and_exact_links: true,
            model_context_probe: None,
        };
        single(Language::Java, &SUPPORT)
    }

    #[cfg(test)]
    thread_local! {
        pub(crate) static MODEL_CONTEXT_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(test)]
    pub fn rust_model_context_fixture(needs_context: bool) -> NeutralRulesFixture {
        static NEEDS_CONTEXT: NeutralFakeHooks = NeutralFakeHooks {
            precedence: &RustPrecedenceRules,
            owner_language: None,
            adapter: &NEUTRAL_ADAPTER,
            direct_type_shapes_and_exact_links: false,
            model_context_probe: Some(true),
        };
        static NO_CONTEXT: NeutralFakeHooks = NeutralFakeHooks {
            precedence: &RustPrecedenceRules,
            owner_language: None,
            adapter: &NEUTRAL_ADAPTER,
            direct_type_shapes_and_exact_links: false,
            model_context_probe: Some(false),
        };
        single(
            Language::Rust,
            if needs_context {
                &NEEDS_CONTEXT
            } else {
                &NO_CONTEXT
            },
        )
    }

    impl Drop for NeutralRulesFixture {
        fn drop(&mut self) {
            OVERLAYS.with(|overlays| {
                let mut overlays = overlays.borrow_mut();
                assert_eq!(
                    overlays.len(),
                    self.depth,
                    "neutral fixture guards must drop in nesting order"
                );
                overlays.pop().expect("live neutral fixture overlay");
            });
        }
    }

    pub(crate) fn overlay(language: Language) -> Option<&'static NeutralFakeHooks> {
        OVERLAYS.with(|overlays| {
            overlays.borrow().iter().rev().find_map(|table| {
                table
                    .iter()
                    .find_map(|&(entry, hooks)| (entry == language).then_some(hooks))
            })
        })
    }
}
