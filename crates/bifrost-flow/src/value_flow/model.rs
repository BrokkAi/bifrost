pub use brokk_bifrost_flow_api::value_flow::model::*;

#[cfg(test)]
mod tests {
    use crate::analyzer::Language;
    use crate::analyzer::semantic::{
        DurableValueIdentity, SemanticLocator, SemanticRole, SourcePosition, SourceSpan,
    };
    use brokk_bifrost_test_macros::hardwon;

    use super::*;

    fn locator(mount: &str, role: SemanticRole, name: &str) -> SemanticLocator {
        let span =
            SourceSpan::new(SourcePosition::new(4, 1, 0), SourcePosition::new(8, 1, 4)).unwrap();
        crate::test_support::function_locator(
            mount,
            "src/fixture.py",
            Language::Python,
            role,
            name,
            span,
        )
    }

    fn lexical_cell_key(
        mount: &str,
        binding_role: &str,
        binding_ordinal: Option<u32>,
    ) -> ValueFlowCarrierKey {
        ValueFlowCarrierKey::LexicalCell {
            locator: locator(mount, SemanticRole::MemoryLocation, "cell"),
            binding: DurableValueIdentity {
                locator: locator(mount, SemanticRole::Value, "binding"),
                role: binding_role.into(),
                ordinal: binding_ordinal,
            },
        }
    }

    #[test]
    #[hardwon(
        "#3099: Lexical-cell structural identity and its digest must distinguish captured bindings that share a location but differ by role or ordinal."
    )]
    fn lexical_cell_key_retains_binding_role_and_ordinal() {
        let base = lexical_cell_key("mount", "parameter", Some(0));
        let changed_role = lexical_cell_key("mount", "local", Some(0));
        let changed_ordinal = lexical_cell_key("mount", "parameter", Some(1));

        assert_ne!(base, changed_role);
        assert_ne!(base, changed_ordinal);
        assert_ne!(base.stable_fingerprint(), changed_role.stable_fingerprint());
        assert_ne!(
            base.stable_fingerprint(),
            changed_ordinal.stable_fingerprint()
        );
    }

    #[test]
    #[hardwon(
        "#3099: Remounted lexical locators remain exactly unequal while producing the same stable fingerprint."
    )]
    fn lexical_cell_key_is_checkout_independent() {
        let first = lexical_cell_key("first checkout", "parameter", Some(0));
        let second = lexical_cell_key("second checkout", "parameter", Some(0));

        assert_ne!(first, second, "mounted locators retain exact equality");
        assert_eq!(first.stable_fingerprint(), second.stable_fingerprint());
    }
    #[test]
    fn carrier_fingerprint_handles_deep_access_paths_iteratively() {
        let locator = locator("mount", SemanticRole::Value, "run");
        let mut carrier = ValueFlowCarrierKey::Value {
            locator,
            role: "seed".into(),
            ordinal: None,
        };
        for index in 0..4_096_u128 {
            carrier = ValueFlowCarrierKey::Location {
                root: Box::new(carrier),
                selectors: vec![ValueFlowSelectorKey::ConstantIndex(index)].into_boxed_slice(),
                exact: true,
            };
        }
        assert_ne!(carrier.stable_fingerprint().as_bytes(), &[0; 32]);
    }
}

#[cfg(test)]
#[path = "identity_boundaries.rs"]
mod identity_boundaries;
