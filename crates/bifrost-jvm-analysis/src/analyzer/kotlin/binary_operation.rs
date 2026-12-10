use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_analysis::analyzer::store::language_support::{
    BinaryOperationTypeProof, BinaryOperationTypeProvider, SelectedTypeHeadSource,
    SelectedTypeOwner,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionBinaryOperator, ResolutionBinaryReference,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_resolution::resolution::{
    ResolutionCompletion, ResolutionIncompleteReason, ResolutionSlotValue, ResolutionTypeRef,
    SemanticId,
};

pub(crate) struct KotlinBinaryOperationTypeProvider;

pub(crate) fn provider() -> std::sync::Arc<
    dyn brokk_bifrost_analysis::analyzer::store::language_support::BinaryOperationTypeProvider,
> {
    std::sync::Arc::new(KotlinBinaryOperationTypeProvider)
}

fn operand_name(
    source: &dyn SelectedTypeHeadSource,
    value: ResolutionSlotValue,
    cancellation: &CancellationToken,
) -> Result<Option<String>> {
    if value.addressable().is_none()
        || value.obligation().is_some()
        || value.ty().indirection() != 0
        || value.ty().reference_indirection() != 0
    {
        return Ok(None);
    }
    Ok(
        match source.selected_owner(value.ty().identity(), cancellation)? {
            Some(SelectedTypeOwner::Intrinsic(entry)) => Some(entry.identity_spelling.to_owned()),
            Some(SelectedTypeOwner::ExternalPath(path)) => Some(path.join(".")),
            _ => None,
        },
    )
}

fn result_type(
    source: &dyn SelectedTypeHeadSource,
    name: &str,
    cancellation: &CancellationToken,
) -> Result<Option<ResolutionSlotValue>> {
    let entry = brokk_bifrost_resolution::resolution::universe::table(Language::Kotlin)
        .iter()
        .find(|entry| entry.identity_spelling == name)
        .copied();
    match entry {
        Some(entry) => Ok(source
            .intern_owner(&SelectedTypeOwner::Intrinsic(entry), cancellation)?
            .map(|identity| {
                ResolutionSlotValue::runtime(ResolutionTypeRef::new(identity, 0), false)
            })),
        None => Ok(None),
    }
}

impl BinaryOperationTypeProvider for KotlinBinaryOperationTypeProvider {
    fn prove_from_left(
        &self,
        source: &mut dyn SelectedTypeHeadSource,
        operator: ResolutionBinaryOperator,
        left: ResolutionSlotValue,
        cancellation: &CancellationToken,
    ) -> Result<Option<ResolutionSlotValue>> {
        if operator != ResolutionBinaryOperator::Add
            || !matches!(
                operand_name(source, left, cancellation)?.as_deref(),
                Some("kotlin.String" | "java.lang.String")
            )
        {
            return Ok(None);
        }
        result_type(source, "java.lang.String", cancellation)
    }

    fn prove(
        &self,
        source: &mut dyn SelectedTypeHeadSource,
        operator: ResolutionBinaryOperator,
        output: SemanticId,
        left: ResolutionSlotValue,
        right: ResolutionSlotValue,
        _right_reference: ResolutionBinaryReference,
        cancellation: &CancellationToken,
    ) -> Result<BinaryOperationTypeProof> {
        let left = operand_name(source, left, cancellation)?;
        let right = operand_name(source, right, cancellation)?;
        let name = (operator == ResolutionBinaryOperator::Add)
            .then(|| {
                brokk_bifrost_analysis::analyzer::languages::language_knowledge(Language::Kotlin)
                    .and_then(|knowledge| {
                        knowledge.numeric_promotion(&[left.as_deref(), right.as_deref()])
                    })
            })
            .flatten();
        let value = match name {
            Some((_, name)) => result_type(source, name, cancellation)?,
            None => None,
        };
        let completion = if value.is_some() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                output,
            )])
        };
        Ok(BinaryOperationTypeProof { value, completion })
    }
}
