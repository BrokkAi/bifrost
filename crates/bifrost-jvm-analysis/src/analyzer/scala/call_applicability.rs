use brokk_bifrost_resolution::resolution::fact_resolution::AnswerMap;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::ArgumentFormalBinding;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::CallApplicabilityAdapter;

use brokk_bifrost_resolution::resolution::fact_resolution::CallTypeSubstitution;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::CandidateAssessment;

use brokk_bifrost_resolution::resolution::fact_resolution::FactEvaluation;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::IntrinsicCallType;

use brokk_bifrost_resolution::resolution::typed_fact_lowering::LoweredCallApplicabilityObligation;

use brokk_bifrost_resolution::resolution::typed_fact_lowering::LoweredCallableSignatureProperty;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::MappingAssessment;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_resolution::resolution::model::SemanticId;

use brokk_bifrost_resolution::resolution::fact_resolution::StateMap;

use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::ReferenceConversion;

use brokk_bifrost_resolution::resolution::model::ResolutionTypeRef;

use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_core::analyzer::resolution_facts::{IntrinsicTypeKind, ResolutionEngineRuleKind};
use brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason;

pub(crate) static SCALA_CALL_APPLICABILITY_ADAPTER: ScalaCallApplicabilityAdapter =
    ScalaCallApplicabilityAdapter;

pub(crate) struct ScalaCallApplicabilityAdapter;

impl CallApplicabilityAdapter for ScalaCallApplicabilityAdapter {
    fn bare_nonapplication_specificity(&self) -> bool {
        true
    }

    fn has_scoped_receiver_extensions(&self) -> bool {
        true
    }

    fn retains_unmodeled_receiver_callables(&self) -> bool {
        false
    }

    fn missing_receiver_extension_reason(
        &self,
    ) -> Option<brokk_bifrost_resolution::resolution::model::FrozenLabel> {
        Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::ScalaGivenExtensionDiscoveryUnavailable)
    }

    fn unmatched_construction_reason(
        &self,
    ) -> Option<brokk_bifrost_resolution::resolution::model::FrozenLabel> {
        Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::ScalaConstructorApplicabilityUnproven)
    }

    fn scoped_extensions_follow_member_selection(&self) -> bool {
        true
    }

    fn has_intrinsic_call_type_table(&self) -> bool {
        true
    }

    fn intrinsic_call_type(
        &self,
        kind: IntrinsicTypeKind,
        spelling: &str,
    ) -> Option<IntrinsicCallType> {
        if kind == IntrinsicTypeKind::Primitive {
            return brokk_bifrost_resolution::resolution::solver_language_hooks::solver_language_hooks(
                brokk_bifrost_core::analyzer::model::Language::Java,
            )
            .and_then(|support| support.call_applicability_adapter())
            .and_then(|adapter| adapter.intrinsic_call_type(kind, spelling));
        }
        if !matches!(
            kind,
            IntrinsicTypeKind::LanguageBuiltin | IntrinsicTypeKind::ExternalOwner
        ) {
            return None;
        }
        Some(match spelling {
            "scala.Boolean" | "kotlin.Boolean" => IntrinsicCallType::Boolean,
            "java.lang.String" | "scala.Predef.String" | "kotlin.String" => {
                IntrinsicCallType::String
            }
            "scala.Byte" | "kotlin.Byte" => IntrinsicCallType::Byte,
            "scala.Short" | "kotlin.Short" => IntrinsicCallType::Short,
            "scala.Char" | "kotlin.Char" => IntrinsicCallType::Char,
            "scala.Int" | "kotlin.Int" => IntrinsicCallType::Int,
            "scala.Long" | "kotlin.Long" => IntrinsicCallType::Long,
            "scala.Float" | "kotlin.Float" => IntrinsicCallType::Float,
            "scala.Double" | "kotlin.Double" => IntrinsicCallType::Double,
            _ => return None,
        })
    }

    fn intrinsic_call_type_converts(
        &self,
        source: IntrinsicCallType,
        target: IntrinsicCallType,
    ) -> bool {
        crate::analyzer::jvm::intrinsic_call_type_converts(source, target)
    }

    fn intrinsic_function_arity(&self, spelling: &str) -> Option<u32> {
        spelling.strip_prefix("scala.Function")?.parse().ok()
    }

    fn result_application_member_names(&self) -> &'static [&'static str] {
        &["apply"]
    }

    fn intrinsic_type_rejects_application(&self, kind: IntrinsicTypeKind, spelling: &str) -> bool {
        matches!(
            kind,
            IntrinsicTypeKind::LanguageBuiltin | IntrinsicTypeKind::ExternalOwner
        ) && spelling.strip_prefix("scala.").is_some_and(|name| {
            brokk_bifrost_jvm::scala::graph::syntax::NON_APPLICABLE_RESULT_TYPES.contains(&name)
        })
    }

    fn map_arguments(
        &self,
        call: &LoweredCallApplicabilityObligation,
        signature: &LoweredCallableSignatureProperty,
    ) -> MappingAssessment {
        let omitted_arguments;
        let call = if call
            .eligible_rules()
            .contains(&ResolutionEngineRuleKind::DefaultConstruction)
        {
            if signature.parameter_lists().is_empty() {
                // A constructor declared without a parameter list takes `new C`,
                // but not `new C()`. This is not application of its result.
                return if call.argument_lists().is_empty() {
                    debug_assert!(call.arguments().is_empty());
                    debug_assert!(signature.parameters().is_empty());
                    MappingAssessment::Mapped {
                        bindings: Vec::new(),
                        used_defaults: 0,
                        used_vararg: false,
                        result_application_lists: Vec::new(),
                    }
                } else {
                    MappingAssessment::Inapplicable(CallableRejectionReason::ListShapeMismatch)
                };
            }
            if call.argument_lists().is_empty() {
                // Scala also permits omission of an empty constructor list.
                // Map it as zero arguments through the existing assessor, so
                // required parameters, defaults and contextual lists still apply.
                omitted_arguments =
                    call.clone()
                        .with_argument_shape(call.language(), Vec::new(), vec![0]);
                &omitted_arguments
            } else {
                call
            }
        } else {
            call
        };
        if call
            .eligible_rules()
            .contains(&ResolutionEngineRuleKind::ScalaInfixArgumentAdaptation)
            && let Some(list) = brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::scala_explicit_parameter_list(call, signature, 0)
        {
            let parameters: Vec<_> = signature
                .parameters()
                .iter()
                .zip(signature.parameter_applicability())
                .filter(|(_, metadata)| metadata.list_ordinal() == list)
                .collect();
            let required = parameters
                .iter()
                .filter(|(parameter, metadata)| {
                    !parameter.repeated() && metadata.semantics_known() && !metadata.has_default()
                })
                .count();
            let repeated = parameters.iter().any(|(parameter, _)| parameter.repeated());
            let accepts = |arity| arity >= required && (repeated || arity <= parameters.len());
            let actual = call
                .arguments()
                .iter()
                .filter(|argument| argument.list_ordinal() == 0)
                .count();
            if actual != 1 && accepts(1) {
                return MappingAssessment::Unknown;
            }
        }
        brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::map_scala_call_shape(
            call,
            signature,
            true,
            true,
            CallableRejectionReason::ArityBelowRequired,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assess_mapped_candidate(
        &self,
        evaluation: &mut FactEvaluation<'_, '_>,
        candidate: SemanticId,
        call: &LoweredCallApplicabilityObligation,
        signature: &LoweredCallableSignatureProperty,
        bindings: &[ArgumentFormalBinding],
        used_vararg: bool,
        type_substitution: &CallTypeSubstitution,
        previous_answers: &AnswerMap,
        previous_states: &StateMap,
        completion: &mut ResolutionCompletion,
    ) -> Result<Option<CandidateAssessment>> {
        evaluation.assess_mapped_exact_candidate(
            candidate,
            call,
            signature,
            bindings,
            used_vararg,
            type_substitution,
            previous_answers,
            previous_states,
            completion,
        )
    }

    fn reference_conversion(
        &self,
        evaluation: &mut FactEvaluation<'_, '_>,
        _operand_slots: [SemanticId; 2],
        source: ResolutionTypeRef,
        target: ResolutionTypeRef,
        states: &StateMap,
    ) -> Result<Option<ReferenceConversion>> {
        evaluation.scala_reference_conversion(source, target, states)
    }
}
