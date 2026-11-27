//! Compatibility path for the storage-neutral resolution algebra.
use brokk_bifrost_core::analyzer::Language;
pub use brokk_bifrost_store_api::resolution::model::*;
/// Lower is stronger. Language-specific order is supplied here; path
/// comparison remains shared and independent of language.
pub(crate) fn binding_origin_rank(language: Language, origin: BindingOrigin) -> Option<u32> {
    crate::analyzer::store::store_language_support_for_hook(language, "precedence_rules")
        .and_then(|support| support.precedence_rules().origin_rank(origin))
}

#[cfg(test)]
mod tests {
    use super::super::completion_reasons::CompletionReasons;
    use super::*;
    use crate::analyzer::resolution::test_support::{endpoint, node, semantic};
    use brokk_bifrost_test_macros::hardwon;
    fn variable(value: &str) -> StackVariableId {
        StackVariableId::for_test(value.as_bytes())
    }
    #[test]
    #[hardwon("#9015: Go completion diagnostics depended on context identity mint order")]
    fn context_reason_rendering_uses_content_order() {
        use crate::analyzer::resolution::SelectedContextIdentities;
        let render = |reverse: bool| {
            let identities = SelectedContextIdentities::new();
            // Mint 02 before 01 in one run; neither mint order may set the
            // diagnostic order.
            let mut digests = [[2_u8; 32], [1_u8; 32]];
            if reverse {
                digests.reverse();
            }
            let reasons = digests.map(|digest| {
                ResolutionIncompleteReason::UnsupportedSemantic(identities.named_semantic(
                    digest,
                    "go-import-incomplete",
                    crate::analyzer::resolution::ReasonDeterminism::Unaudited,
                    "provider",
                ))
            });
            let completion = ResolutionCompletion::incomplete(reasons);
            let rendered: String = content_ordered_completion_debug(&completion, |key| {
                let number = key
                    .context_number()
                    .expect("test reasons are context-local");
                identities
                    .content_digest(number)
                    .expect("test reason has content")
            });
            rendered
        };
        let expected = format!(
            "Incomplete([UnsupportedSemantic({}), UnsupportedSemantic({})])",
            "01".repeat(32),
            "02".repeat(32),
        );
        assert_eq!(render(false), expected);
        assert_eq!(render(true), expected);
    }

    #[cfg(test)]
    #[test]
    fn endpoint_compatibility_matches_full_composition_and_cancels_without_evidence_copy() {
        use super::super::engine::CANCELLATION_QUANTUM;

        let seam = node("endpoint-compatibility-seam");
        let lookup = semantic("endpoint-compatibility-lookup");
        let left = PartialPath::new(
            endpoint(node("endpoint-compatibility-left"), Vec::new(), Vec::new()),
            endpoint(seam, vec![lookup], Vec::new()),
            Vec::new(),
            vec![WitnessStep::Node(seam)],
            ResolutionCompletion::Complete,
        );
        let right = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::open(vec![lookup], variable("endpoint-compatibility-tail")),
                StackPattern::closed(Vec::new()),
            ),
            endpoint(node("endpoint-compatibility-right"), Vec::new(), Vec::new()),
            Vec::new(),
            vec![WitnessStep::Node(seam)],
            ResolutionCompletion::Complete,
        );
        let full = left.concatenate(&right).map(|_| ());
        let compatibility = left
            .end()
            .can_concatenate_with_poll(right.start(), &mut || false)
            .expect("uncancelled endpoint compatibility completes");
        assert_eq!(compatibility, full);

        let mismatched = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::closed([semantic("endpoint-compatibility-other")]),
                StackPattern::closed(Vec::new()),
            ),
            endpoint(
                node("endpoint-compatibility-mismatch-end"),
                Vec::new(),
                Vec::new(),
            ),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let full_mismatch = left.concatenate(&mismatched).map(|_| ());
        let endpoint_mismatch = left
            .end()
            .can_concatenate_with_poll(mismatched.start(), &mut || false)
            .expect("uncancelled endpoint mismatch completes");
        assert_eq!(endpoint_mismatch, full_mismatch);
        assert!(matches!(
            endpoint_mismatch,
            Err(PathCompositionError::SymbolStack(
                StackUnificationError::FixedCellMismatch { .. }
            ))
        ));

        let large = EndpointSignature::new(
            seam,
            StackPattern::open(
                std::iter::repeat_n(lookup, CANCELLATION_QUANTUM + 1).collect::<Vec<_>>(),
                variable("endpoint-compatibility-large-tail"),
            ),
            StackPattern::closed(Vec::new()),
        );
        let mut polls = 0_usize;
        assert!(
            left.end()
                .can_concatenate_with_poll(&large, &mut || {
                    polls += 1;
                    polls > CANCELLATION_QUANTUM
                })
                .is_none()
        );
        assert_eq!(polls, CANCELLATION_QUANTUM + 1);
    }

    #[cfg(test)]
    #[test]
    fn polled_path_construction_matches_public_semantics_and_cancels_inside_completion() {
        use super::super::engine::CANCELLATION_QUANTUM;

        let start = endpoint(node("polled-construction-start"), Vec::new(), Vec::new());
        let end = endpoint(node("polled-construction-end"), Vec::new(), Vec::new());
        let reason =
            ResolutionIncompleteReason::UnsupportedSemantic(semantic("polled-construction-gap"));
        let completion = ResolutionCompletion::Incomplete(CompletionReasons::from(
            std::iter::repeat_n(reason, CANCELLATION_QUANTUM + 1).collect::<Vec<_>>(),
        ));
        let expected = PartialPath::new(
            start.clone(),
            end.clone(),
            Vec::new(),
            Vec::new(),
            completion.clone(),
        );
        let actual = PartialPath::new_with_poll(
            start.clone(),
            end.clone(),
            Vec::new().into_boxed_slice(),
            Vec::new().into_boxed_slice(),
            completion.clone(),
            &mut || false,
        )
        .expect("uncancelled path construction completes");
        assert_eq!(actual, expected);

        let mut polls = 0_usize;
        assert!(
            PartialPath::new_with_poll(
                start,
                end,
                Vec::new().into_boxed_slice(),
                Vec::new().into_boxed_slice(),
                completion,
                &mut || {
                    polls += 1;
                    polls > CANCELLATION_QUANTUM
                },
            )
            .is_none()
        );
        assert_eq!(polls, CANCELLATION_QUANTUM + 1);
    }

    #[cfg(test)]
    #[test]
    fn polled_path_clone_and_composition_cancel_inside_one_large_path() {
        use super::super::engine::CANCELLATION_QUANTUM;

        let seam = node("polled-large-path-seam");
        let large = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                node("polled-large-path-end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            std::iter::repeat_n(
                WitnessStep::Node(node("polled-large-path-witness")),
                CANCELLATION_QUANTUM + 1,
            )
            .collect::<Vec<_>>(),
            ResolutionCompletion::Complete,
        );
        let left = PartialPath::new(
            EndpointSignature::new(
                node("polled-large-path-start"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                seam,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let cancelled_after_quantum = |polls: &mut usize| {
            *polls += 1;
            *polls > CANCELLATION_QUANTUM
        };
        let mut clone_polls = 0_usize;
        let mut composition_polls = 0_usize;
        let mut canonicalization_polls = 0_usize;

        let expected_canonical = large.clone().canonicalized_observations();
        let actual_canonical = large
            .clone()
            .canonicalized_observations_with_poll(&mut || false)
            .expect("uncancelled canonicalization completes");
        assert_eq!(actual_canonical, expected_canonical);

        assert!(
            large
                .clone_with_poll(&mut || cancelled_after_quantum(&mut clone_polls))
                .is_none(),
            "a cancelled clone must not expose a structural prefix"
        );
        assert!(
            left.concatenate_with_poll(&large, &mut || cancelled_after_quantum(
                &mut composition_polls
            ),)
                .is_none(),
            "cancellation is distinct from a stack-unification failure"
        );
        assert!(
            large
                .canonicalized_observations_with_poll(&mut || {
                    cancelled_after_quantum(&mut canonicalization_polls)
                })
                .is_none(),
            "cancelled observation canonicalization must not expose a path prefix"
        );
        assert_eq!(clone_polls, CANCELLATION_QUANTUM + 1);
        assert_eq!(composition_polls, CANCELLATION_QUANTUM + 1);
        assert_eq!(canonicalization_polls, CANCELLATION_QUANTUM + 1);
    }
}
