//! Request-local proofs from selected Rust type identities and enum syntax.

const BUDGET_STOP: brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason =
    brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason::OperationalStop {
        cause: brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Budget,
    };

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::operation::open::SelectedOperationOpenOutcome as SelectedResolutionOperationOpenOutcome;
use brokk_bifrost_analysis::analyzer::operation::{RustSelectedOperation, SelectedOperationExt};
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use std::cell::RefCell;
use std::sync::Arc;

use crate::analyzer::rust::RustAnalyzer;

use crate::analyzer::rust::native_points::RustDefinitionOperationFactory;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_resolution::resolution::batch::ResolutionBatchMetrics;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_resolution::resolution::model::ResolutionTypeRef;

use crate::analyzer::semantic::{
    BarrierObservation, ObservedValueType, SemanticProviderError, SemanticRequest, SemanticWork,
    SourceMappingKind, ValueHandle, ValueShape, ValueTypeBarrierContext, ValueTypeBarrierDecision,
    ValueTypeBarrierReason, ValueTypePredicate, prepare_value_type_barrier_source,
    value_type_barrier_source_matches,
};
use brokk_bifrost_analysis::analyzer::lexical_definitions::{
    LexicalBindingResolution, resolve_lexical_binding,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionLocated;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustCallerReferenceOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustReferenceAnswer;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustSourceDefinition;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustTypeProjection;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;

use ValueTypeBarrierDecision::{ProvenMatch, ProvenNonMatch, Undecided};
use ValueTypeBarrierReason::{
    AmbiguousType, Cancelled, IncompleteEnumSurface, IncompleteType, UnavailableObservation,
    UnknownType,
};

struct RustBarrierContext<'a> {
    // The analyzer the service was opened on, which may be an enclosing
    // multi-analyzer; the capture records through it, not through `rust`.
    analyzer: &'a dyn IAnalyzer,
    rust: &'a RustAnalyzer,
    state: CaptureScopedMemo<RefCell<RustBarrierState<'a>>>,
}

enum ObservedTypeDeferredProof {
    NominalSyntax(std::ops::Range<usize>),
    DestructuredTupleParam {
        decl_range: std::ops::Range<usize>,
        binder_range: std::ops::Range<usize>,
    },
}

struct RustBarrierState<'a> {
    operation: Option<Box<dyn RustSelectedOperation<'a> + 'a>>,
    unavailable: ValueTypeBarrierReason,
    values: HashMap<(ValueHandle, ValueTypePredicate), ValueTypeBarrierDecision>,
    // Native refusals use every receiver limit. Semantic refusals additionally
    // retain the remaining resident row/byte limits that caused them.
    budget_failures: HashSet<(ValueHandle, ValueTypePredicate, ReceiverAnalysisBudget)>,
    semantic_failures: HashSet<(ValueHandle, ValueTypePredicate, SemanticWork)>,
    distinct_values: HashSet<ValueHandle>,
    budget_hits: usize,
    budget_refusals: usize,
    types: HashMap<(ResolutionTypeRef, ValueTypePredicate), ValueTypeBarrierDecision>,
    syntax: HashMap<ProjectFile, Arc<PreparedSyntaxTree>>,
    observation_hits: usize,
    observation_misses: usize,
    native_type_lookups: usize,
    budget_short_circuits: usize,
}

pub(crate) fn open<'a>(
    analyzer: &'a dyn IAnalyzer,
    cancellation: &CancellationToken,
) -> Result<Box<dyn ValueTypeBarrierContext + 'a>, SemanticProviderError> {
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer)
        .expect("Rust support belongs to a Rust analyzer");
    let mut unavailable = if cancellation.is_cancelled() {
        Cancelled
    } else {
        IncompleteType
    };
    let operation = match RustDefinitionOperationFactory::new(analyzer, cancellation) {
        Some(factory) => match factory
            .open(cancellation)
            .map_err(|error| SemanticProviderError::source_access(error.to_string()))?
        {
            SelectedOperationOpenOutcome::Ready(mut operation) => {
                operation.release_rust_operation_activity();
                Some(operation as Box<dyn RustSelectedOperation<'a> + 'a>)
            }
            SelectedOperationOpenOutcome::Cancelled => {
                unavailable = Cancelled;
                None
            }
            SelectedOperationOpenOutcome::Unavailable(_)
            | SelectedOperationOpenOutcome::Stale(_) => None,
        },
        None => None,
    };
    Ok(Box::new(RustBarrierContext {
        analyzer,
        rust,
        state: CaptureScopedMemo::new(RefCell::new(RustBarrierState {
            operation,
            unavailable,
            values: HashMap::default(),
            budget_failures: HashSet::default(),
            semantic_failures: HashSet::default(),
            distinct_values: HashSet::default(),
            budget_hits: 0,
            budget_refusals: 0,
            types: HashMap::default(),
            syntax: HashMap::default(),
            observation_hits: 0,
            observation_misses: 0,
            native_type_lookups: 0,
            budget_short_circuits: 0,
        })),
    }))
}

impl RustBarrierContext<'_> {
    fn observed_type_impl(
        &self,
        observation: &BarrierObservation,
        request: &mut SemanticRequest<'_>,
        guard_binding: bool,
    ) -> Result<ObservedValueType, SemanticProviderError> {
        let undecided = || ObservedValueType::Undecided(UnavailableObservation);
        if request.cancellation.is_cancelled() {
            return Ok(ObservedValueType::Undecided(Cancelled));
        }
        let procedure = observation.point().procedure();
        let semantics = procedure.semantics();
        let value = semantics
            .value(observation.value())
            .expect("validated observation value");
        let mapping = semantics
            .source_mapping(value.source)
            .expect("validated source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return Ok(undecided());
        }
        let file = ProjectFile::new(
            self.rust.inner.project().root(),
            mapping.locator.path().as_path(),
        );
        if procedure.artifact().key().mount()
            != crate::analyzer::semantic::WorkspaceMountId::from_root(file.root())
        {
            return Ok(undecided());
        }
        self.state.read(&memo_attribution(self.analyzer), |state| {
            let deferred = 'fast: {
                let mut state = state.borrow_mut();
                let prepared = match prepare_value_type_barrier_source(
                    &self.rust.inner,
                    &mut state.syntax,
                    &file,
                    request,
                ) {
                    Ok(prepared) => prepared,
                    Err(reason) => return Ok(ObservedValueType::Undecided(reason)),
                };
                if !value_type_barrier_source_matches(observation, &prepared)
                    || !self
                        .rust
                        .inner
                        .source_matches_selected_native_content(&file, prepared.source())
                {
                    return Ok(undecided());
                }
                let span = mapping.locator.anchor().span();
                let Some(expression) = prepared.tree().root_node().named_descendant_for_byte_range(
                    span.start_byte() as usize,
                    span.end_byte() as usize,
                ) else {
                    return Ok(undecided());
                };
                if expression.start_byte() != span.start_byte() as usize
                    || expression.end_byte() != span.end_byte() as usize
                    || expression.has_error()
                    || expression.is_missing()
                {
                    return Ok(undecided());
                }
                let source = prepared.source();
                let literal = match expression.kind() {
                    "boolean_literal" | "true" | "false" => Some("bool"),
                    // A byte literal (`b'a'`) shares this kind but is a `u8`.
                    "char_literal" => {
                        match brokk_bifrost_rust::syntax::rust_literal_type(expression, source) {
                            Some(brokk_bifrost_rust::syntax::RustLiteralType::Exact {
                                primitive,
                                reference_layers: 0,
                            }) => Some(primitive),
                            _ => None,
                        }
                    }
                    "integer_literal" => {
                        super::semantic::rust_integer_literal_parts(source, expression)
                            .and_then(|(_, suffix)| (!suffix.is_empty()).then_some(suffix))
                    }
                    _ => None,
                };
                if let Some(canonical) = literal {
                    return Ok(ObservedValueType::Named {
                        canonical: canonical.to_owned(),
                    });
                }
                let Some(name) = brokk_bifrost_rust::structural::expression_name_node(expression)
                    .or_else(|| {
                        guard_binding
                            .then(|| expression.child_by_field_name("pattern"))
                            .flatten()
                            .filter(|pattern| pattern.kind() == "identifier")
                    })
                else {
                    return Ok(undecided());
                };
                let direct_decl_owner = guard_binding
                    .then(|| super::std_types::binding_pattern_owner(name, name.byte_range()))
                    .flatten();
                let Some(identifier) = source.get(name.start_byte()..name.end_byte()) else {
                    return Ok(undecided());
                };
                // At its own declaration the name resolves outward past the
                // `let`/parameter being declared, so an unannotated `let n = ...`
                // or destructuring pattern must stay on its own declaration and
                // never take a shadowed outer binding's type.
                let (declared, declaration_is_direct) = match direct_decl_owner {
                    Some(owner) => {
                        let is_direct = owner.child_by_field_name("pattern").is_some_and(|p| {
                            super::std_types::pattern_is_direct_binding(p, name.byte_range())
                        });
                        if is_direct {
                            (owner.child_by_field_name("type"), true)
                        } else if owner.kind() == "parameter" {
                            break 'fast ObservedTypeDeferredProof::DestructuredTupleParam {
                                decl_range: owner.byte_range(),
                                binder_range: name.byte_range(),
                            };
                        } else {
                            return Ok(undecided());
                        }
                    }
                    None => {
                        let Some(binding) = resolve_lexical_binding(
                            Language::Rust,
                            prepared.tree().root_node(),
                            source,
                            name.start_byte(),
                            name.end_byte(),
                            identifier,
                        ) else {
                            return Ok(undecided());
                        };
                        let is_parameter =
                            matches!(binding, LexicalBindingResolution::Parameter(_));
                        let (LexicalBindingResolution::Parameter(definition)
                        | LexicalBindingResolution::OtherLocal(definition)) = binding;
                        let Some(decl_node) =
                            prepared.tree().root_node().named_descendant_for_byte_range(
                                definition.declaration_range.start_byte,
                                definition.declaration_range.end_byte,
                            )
                        else {
                            return Ok(undecided());
                        };
                        let name_range =
                            definition.name_range.start_byte..definition.name_range.end_byte;
                        let Some(owner) =
                            super::std_types::binding_pattern_owner(decl_node, name_range.clone())
                        else {
                            return Ok(undecided());
                        };
                        let is_direct = owner.child_by_field_name("pattern").is_some_and(|p| {
                            super::std_types::pattern_is_direct_binding(p, name_range.clone())
                        });
                        if is_direct {
                            (owner.child_by_field_name("type"), false)
                        } else if is_parameter && owner.kind() == "parameter" {
                            break 'fast ObservedTypeDeferredProof::DestructuredTupleParam {
                                decl_range: definition.declaration_range.start_byte
                                    ..definition.declaration_range.end_byte,
                                binder_range: name_range,
                            };
                        } else {
                            return Ok(undecided());
                        }
                    }
                };
                let Some(ty) = declared else {
                    return Ok(undecided());
                };
                // Gate reference, pointer, and other non-named shapes BEFORE any
                // nominal helper (which strips `&`/`&mut` syntax). Only immutable
                // `&str` proceeds to the selected-intrinsic primitive check.
                let primitive = match ty.kind() {
                    "primitive_type" => Some(ty),
                    "reference_type" => {
                        let is_mut = (0..ty.named_child_count())
                            .filter_map(|index| ty.named_child(index))
                            .any(|child| child.kind() == "mutable_specifier");
                        let inner_str = (!is_mut)
                            .then(|| ty.child_by_field_name("type"))
                            .flatten()
                            .filter(|inner| {
                                inner.kind() == "primitive_type"
                                    && source.get(inner.start_byte()..inner.end_byte())
                                        == Some("str")
                            });
                        if let Some(str_node) = inner_str {
                            Some(str_node)
                        } else {
                            return Ok(ObservedValueType::NonNamed(ValueShape::Pointer));
                        }
                    }
                    "pointer_type" => {
                        return Ok(ObservedValueType::NonNamed(ValueShape::Pointer));
                    }
                    "array_type" => {
                        return Ok(ObservedValueType::NonNamed(ValueShape::Array));
                    }
                    "slice_type" => {
                        return Ok(ObservedValueType::NonNamed(ValueShape::Slice));
                    }
                    "function_type" => {
                        return Ok(ObservedValueType::NonNamed(ValueShape::Function));
                    }
                    "dynamic_type" => {
                        return Ok(ObservedValueType::NonNamed(ValueShape::Interface));
                    }
                    "type_identifier"
                    | "scoped_type_identifier"
                    | "generic_type"
                    | "generic_type_with_turbofish"
                    | "identifier"
                    | "scoped_identifier" => None,
                    _ => return Ok(ObservedValueType::Undecided(UnknownType)),
                };
                let Some(primitive) = primitive else {
                    break 'fast ObservedTypeDeferredProof::NominalSyntax(ty.byte_range());
                };
                let Some(spelling) = source.get(primitive.start_byte()..primitive.end_byte())
                else {
                    return Ok(undecided());
                };
                let Some(operation) = state.operation.as_mut() else {
                    return Ok(undecided());
                };
                // The Rust resolver replaces primitive intrinsic seeds when lexical
                // declarations shadow their spelling. Only its selected intrinsic
                // identity can establish that this occurrence denotes a builtin.
                let focus = if declaration_is_direct {
                    primitive
                } else {
                    name
                };
                let locator = SelectedSemanticLocator::for_reference_range(
                    "rust",
                    mapping.locator.path().as_str(),
                    focus.start_byte(),
                    focus.end_byte(),
                );
                let answer = operation
                    .resolve_rust_type_for_caller_bounded(
                        file.rel_path(),
                        &locator,
                        ReceiverAnalysisBudget::default(),
                        request.cancellation,
                        &mut SelectedResolutionContextMetrics,
                        &mut ResolutionBatchMetrics::default(),
                    )
                    .map_err(|error| SemanticProviderError::source_access(error.to_string()))?;
                let work = answer.work();
                request.budget.charge_work(SemanticWork {
                    events: work.scope_nodes,
                    ..Default::default()
                });
                if !request.charge_execution_traversal(work.scope_nodes) {
                    return Ok(ObservedValueType::Undecided(BUDGET_STOP));
                }
                let BoundedResolution::Complete {
                    value:
                        SelectedRustCallerReferenceOutcome::Operation(
                            SelectedResolutionOperationOutcome::Native(
                                SelectedResolutionLocated::Found(answers),
                            ),
                        ),
                    ..
                } = answer
                else {
                    return Ok(match answer {
                        BoundedResolution::Cancelled { .. } => {
                            ObservedValueType::Undecided(Cancelled)
                        }
                        BoundedResolution::Exceeded { .. } => {
                            ObservedValueType::Undecided(BUDGET_STOP)
                        }
                        BoundedResolution::Unavailable { .. } => {
                            ObservedValueType::Undecided(UnavailableObservation)
                        }
                        BoundedResolution::Complete { .. } => undecided(),
                    });
                };
                if answers.is_empty() {
                    return Ok(undecided());
                }
                for answer in &answers {
                    brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                        self.analyzer, answer.resolution.binding().completion(), &[],
                    );
                }
                let mut selection =
                    brokk_bifrost_analysis::analyzer::native_points::BarrierValueTypeSelection::default();
                let mut proven = true;
                for answer in &answers {
                    if !answer.macro_expansion_gaps.is_empty()
                        || !answer.generated_surface_gaps.is_empty()
                        || answer.resolution.binding().targets().len() > 1
                    {
                        proven = false;
                        break;
                    }
                    let ty = match selection.observe(&answer.resolution, None) {
                        Ok(Some(ty)) => ty,
                        _ => {
                            proven = false;
                            break;
                        }
                    };
                    if !answer.projection.intrinsic_types.iter().any(|intrinsic| {
                        intrinsic.identity() == ty.identity()
                            && intrinsic.kind() == IntrinsicTypeKind::Primitive
                            && intrinsic.spelling() == spelling
                    }) {
                        proven = false;
                        break;
                    }
                }
                proven &= selection.finish().is_ok();
                let canonical = if proven {
                    if ty.kind() == "reference_type" {
                        (spelling == "str").then_some("&str")
                    } else {
                        Some(spelling)
                    }
                } else {
                    None
                };
                return Ok(
                    canonical.map_or_else(undecided, |canonical| ObservedValueType::Named {
                        canonical: canonical.to_owned(),
                    }),
                );
            };
            Ok(self.resolve_deferred_observed_type(&file, deferred, request))
        })
    }

    fn resolve_deferred_observed_type(
        &self,
        file: &ProjectFile,
        deferred: ObservedTypeDeferredProof,
        request: &mut SemanticRequest<'_>,
    ) -> ObservedValueType {
        match deferred {
            ObservedTypeDeferredProof::NominalSyntax(ty_range) => {
                self.observed_nominal_syntax(file, ty_range, request)
            }
            ObservedTypeDeferredProof::DestructuredTupleParam {
                decl_range,
                binder_range,
            } => self.observed_destructured_tuple_param(file, decl_range, binder_range, request),
        }
    }

    fn observed_nominal_syntax(
        &self,
        file: &ProjectFile,
        ty_range: std::ops::Range<usize>,
        request: &mut SemanticRequest<'_>,
    ) -> ObservedValueType {
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        if request.cancellation.is_cancelled() {
            return ObservedValueType::Undecided(Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return ObservedValueType::Undecided(BUDGET_STOP);
        }
        let Some(proof) = super::std_types::RustTypeProof::for_request(
            self.analyzer,
            Some(request.cancellation.clone()),
        ) else {
            return ObservedValueType::Undecided(UnavailableObservation);
        };
        let attempt =
            super::std_types::completed_proof(self.analyzer, Some(request.cancellation), || {
                let rust_source = proof.source(file)?;
                let ty_node = rust_source
                    .tree()
                    .root_node()
                    .named_descendant_for_byte_range(ty_range.start, ty_range.end)
                    .filter(|node| node.byte_range() == ty_range && !node.has_error())?;
                proof
                    .nominal_type_owner(&rust_source, ty_node)
                    .map(|(owner, _)| owner)
            });
        match attempt {
            super::std_types::RustProofAttempt::Complete(Some(canonical)) => {
                ObservedValueType::Named { canonical }
            }
            super::std_types::RustProofAttempt::Complete(None) => {
                ObservedValueType::Undecided(UnknownType)
            }
            super::std_types::RustProofAttempt::Incomplete { cause, .. } => match cause {
                Some(DerivationExecutionCause::Cancelled) => {
                    ObservedValueType::Undecided(Cancelled)
                }
                Some(DerivationExecutionCause::Budget) => ObservedValueType::Undecided(BUDGET_STOP),
                Some(DerivationExecutionCause::Provider | DerivationExecutionCause::Snapshot) => {
                    ObservedValueType::Undecided(UnavailableObservation)
                }
                None => ObservedValueType::Undecided(IncompleteType),
            },
        }
    }

    fn observed_destructured_tuple_param(
        &self,
        file: &ProjectFile,
        decl_range: std::ops::Range<usize>,
        binder_range: std::ops::Range<usize>,
        request: &mut SemanticRequest<'_>,
    ) -> ObservedValueType {
        if request.cancellation.is_cancelled() {
            return ObservedValueType::Undecided(Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return ObservedValueType::Undecided(BUDGET_STOP);
        }
        let Some(proof) = super::std_types::RustTypeProof::for_request(
            self.analyzer,
            Some(request.cancellation.clone()),
        ) else {
            return ObservedValueType::Undecided(UnavailableObservation);
        };
        match proof.destructured_tuple_parameter_field_type_at_ranges(
            file,
            decl_range,
            binder_range,
        ) {
            super::std_types::TupleFieldTypeResolution::Resolved(ty) => {
                self.observed_type_from_model_type_ref(&ty)
            }
            super::std_types::TupleFieldTypeResolution::ContentUnknown => {
                ObservedValueType::Undecided(UnknownType)
            }
            super::std_types::TupleFieldTypeResolution::FixedLimit => {
                ObservedValueType::Undecided(IncompleteType)
            }
            super::std_types::TupleFieldTypeResolution::BudgetExhausted => {
                ObservedValueType::Undecided(BUDGET_STOP)
            }
            super::std_types::TupleFieldTypeResolution::Cancelled => {
                ObservedValueType::Undecided(Cancelled)
            }
        }
    }

    fn observed_type_from_model_type_ref(
        &self,
        ty: &crate::analyzer::semantic_model::TypeRef,
    ) -> ObservedValueType {
        use crate::analyzer::semantic_model::{
            SemanticModelNamespace, SemanticModelSymbolKind, TypeRef,
        };
        match ty {
            // `TypeRef::ByRef` does not distinguish `&T` from `&mut T`, so it
            // must never be promoted to referent-immutable `Named("&str")`.
            TypeRef::ByRef { .. } | TypeRef::Pointer { .. } => {
                ObservedValueType::NonNamed(ValueShape::Pointer)
            }
            TypeRef::Array { .. } | TypeRef::FixedArray { .. } => {
                ObservedValueType::NonNamed(ValueShape::Array)
            }
            TypeRef::Slice { .. } => ObservedValueType::NonNamed(ValueShape::Slice),
            TypeRef::Map { .. } => ObservedValueType::NonNamed(ValueShape::Map),
            TypeRef::Channel { .. } => ObservedValueType::NonNamed(ValueShape::Channel),
            TypeRef::Function { .. } => ObservedValueType::NonNamed(ValueShape::Function),
            TypeRef::Named {
                name, arguments, ..
            } => {
                if arguments.is_empty() {
                    let prim = name.strip_prefix("std.primitive.").unwrap_or(name.as_str());
                    if super::call_conversion::primitive_for_spelling(prim).is_some() {
                        return ObservedValueType::Named {
                            canonical: prim.to_owned(),
                        };
                    }
                }
                let Some(overlay) = self.analyzer.semantic_model_overlay_read().published() else {
                    return ObservedValueType::Undecided(UnknownType);
                };
                let Some(symbol) = overlay
                    .symbols_named_in_family(
                        name,
                        Language::Rust.config_label(),
                        SemanticModelNamespace::TypeOrModule,
                    )
                    .unique()
                else {
                    return ObservedValueType::Undecided(UnknownType);
                };
                if !symbol.provenance.ambiguous
                    && symbol.externally_visible()
                    && symbol.language == Language::Rust.config_label()
                    && matches!(
                        symbol.kind,
                        SemanticModelSymbolKind::Struct
                            | SemanticModelSymbolKind::Enum
                            | SemanticModelSymbolKind::Union
                    )
                {
                    ObservedValueType::Named {
                        canonical: symbol.qualified_name.clone(),
                    }
                } else {
                    ObservedValueType::Undecided(UnknownType)
                }
            }
            TypeRef::Declared { id, arguments, .. } => {
                let Some(overlay) = self.analyzer.semantic_model_overlay_read().published() else {
                    return ObservedValueType::Undecided(UnknownType);
                };
                let Some(symbol) = overlay
                    .symbols_with_id_in_family(id, Language::Rust.config_label())
                    .unique()
                else {
                    return ObservedValueType::Undecided(UnknownType);
                };
                if arguments.is_empty()
                    && let Some(prim) = symbol.qualified_name.strip_prefix("std.primitive.")
                    && super::call_conversion::primitive_for_spelling(prim).is_some()
                {
                    return ObservedValueType::Named {
                        canonical: prim.to_owned(),
                    };
                }
                if !symbol.provenance.ambiguous
                    && symbol.externally_visible()
                    && symbol.language == Language::Rust.config_label()
                    && matches!(
                        symbol.kind,
                        SemanticModelSymbolKind::Struct
                            | SemanticModelSymbolKind::Enum
                            | SemanticModelSymbolKind::Union
                    )
                {
                    ObservedValueType::Named {
                        canonical: symbol.qualified_name.clone(),
                    }
                } else {
                    ObservedValueType::Undecided(UnknownType)
                }
            }
            TypeRef::Unknown
            | TypeRef::TypeParameter { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Tuple { .. }
            | TypeRef::Projection { .. } => ObservedValueType::Undecided(UnknownType),
        }
    }
}

impl ValueTypeBarrierContext for RustBarrierContext<'_> {
    fn guard_interior_mutability(
        &self,
        observation: &BarrierObservation,
        request: &mut SemanticRequest<'_>,
    ) -> crate::analyzer::semantic::partial_flow::guard_bindings::GuardInteriorMutability {
        let observed = self.observed_type_impl(observation, request, true).ok();
        super::std_types::guard_stability::for_observation(
            self.analyzer,
            observation,
            observed.as_ref(),
            request,
        )
    }

    fn guard_storage_exclusivity(
        &self,
        observation: &BarrierObservation,
        request: &mut SemanticRequest<'_>,
    ) -> crate::analyzer::semantic::partial_flow::guard_bindings::GuardStorageExclusivity {
        super::std_types::guard_stability::storage_exclusivity(self.analyzer, observation, request)
    }

    fn guard_comparison_semantics(
        &self,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        guard: &crate::analyzer::semantic::GuardFact,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), crate::analyzer::semantic::partial_flow::guard_bindings::GuardBindingReason>
    {
        super::std_types::guard_stability::comparison_semantics(
            self.analyzer,
            procedure,
            guard,
            request,
        )
    }

    fn guard_argument_nonmutating(
        &self,
        formal: &BarrierObservation,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), crate::analyzer::semantic::partial_flow::guard_bindings::GuardBindingReason>
    {
        super::std_types::guard_stability::argument_nonmutating(self.analyzer, formal, request)
    }

    fn guard_type_ref_interior_mutability(
        &self,
        ty: &crate::analyzer::semantic_model::TypeRef,
        request: &mut SemanticRequest<'_>,
    ) -> crate::analyzer::semantic::partial_flow::guard_bindings::GuardInteriorMutability {
        super::std_types::guard_stability::type_ref_interior_mutability(self.analyzer, ty, request)
    }

    fn guard_type_ref_storage_exclusivity(
        &self,
        ty: &crate::analyzer::semantic_model::TypeRef,
        request: &mut SemanticRequest<'_>,
    ) -> crate::analyzer::semantic::partial_flow::guard_bindings::GuardStorageExclusivity {
        super::std_types::guard_stability::type_ref_storage_exclusivity(self.analyzer, ty, request)
    }

    fn observed_type(
        &self,
        observation: &BarrierObservation,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ObservedValueType, SemanticProviderError> {
        self.observed_type_impl(observation, request, false)
    }

    fn classify(
        &self,
        observation: &BarrierObservation,
        predicate: ValueTypePredicate,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(Undecided(Cancelled));
        }
        self.state.read(&memo_attribution(self.analyzer), |state| {
            let mut state = state.borrow_mut();
            let value = observation
                .point()
                .procedure()
                .value_handle(observation.value())
                .expect("observation value was validated at construction");
            state.distinct_values.insert(value.clone());
            let key = (value, predicate);
            if let Some(&decision) = state.values.get(&key) {
                // Native lookup reads this value's immutable source mapping, not
                // the point or phase at which propagation observes it. The handle
                // includes materialization identity; another procedure body cannot
                // reuse this proof merely because its dense ValueId is equal.
                // The proof was validated before entering this request's memo.
                state.observation_hits += 1;
                return Ok(decision);
            }
            let semantic_key = (key.0.clone(), predicate, request.budget.remaining());
            if state.semantic_failures.contains(&semantic_key)
                || state.budget_failures.contains(&(
                    key.0.clone(),
                    predicate,
                    ReceiverAnalysisBudget::default(),
                ))
            {
                // One bounded attempt per value/predicate/full budget in this query.
                // Later native cache warming deliberately does not retry that budget.
                state.observation_hits += 1;
                state.budget_hits += 1;
                return Ok(Undecided(BUDGET_STOP));
            }
            state.observation_misses += 1;
            let decision =
                self.classify_observation(&mut state, observation, predicate, request)?;
            let decision = if let Some(operation) = state.operation.as_mut() {
                match operation
                    .finish_native(
                        decision,
                        &ResolutionCompletion::Complete,
                        request.cancellation,
                    )
                    .map_err(|error| SemanticProviderError::source_access(error.to_string()))?
                {
                    SelectedResolutionOperationOutcome::Native(decision) => decision,
                    SelectedResolutionOperationOutcome::Cancelled(_) => Undecided(Cancelled),
                    SelectedResolutionOperationOutcome::Stale(_)
                    | SelectedResolutionOperationOutcome::Unavailable(_) => {
                        Undecided(IncompleteType)
                    }
                }
            } else {
                decision
            };
            if decision == Undecided(BUDGET_STOP) {
                state.semantic_failures.insert(semantic_key);
            } else if !matches!(decision, Undecided(reason) if reason.is_operational()) {
                // A provider stop is transient: a later classification in the
                // same request must retry rather than replay the failure.
                state.values.insert(key, decision);
            }
            Ok(decision)
        })
    }
}

impl Drop for RustBarrierContext<'_> {
    fn drop(&mut self) {
        // Profiling output only: `account` reads the counters without binding
        // the memo to a capture, which a drop outside any capture must not do.
        self.state.account(|state| {
            let state = state.borrow();
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "taint.barriers.rust.counts operation_opens={} observation_hits={} observation_misses={} value_predicate_keys={} type_predicate_keys={} native_type_lookups={} budget_short_circuits={} distinct_value_keys={} budget_refusals={} budget_memo_hits={} native_failure_keys={} prepared_files={}",
                    usize::from(state.operation.is_some()),
                    state.observation_hits,
                    state.observation_misses,
                    state.values.len(),
                    state.types.len(),
                    state.native_type_lookups,
                    state.budget_short_circuits,
                    state.distinct_values.len(),
                    state.budget_refusals,
                    state.budget_hits,
                    state.budget_failures.len(),
                    state.syntax.len(),
                )
            });
            0
        });
    }
}

impl RustBarrierContext<'_> {
    fn classify_observation(
        &self,
        state: &mut RustBarrierState<'_>,
        observation: &BarrierObservation,
        predicate: ValueTypePredicate,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
        let procedure = observation.point().procedure();
        let semantics = procedure.semantics();
        let value = semantics
            .value(observation.value())
            .expect("observation value was validated at construction");
        let mapping = semantics
            .source_mapping(value.source)
            .expect("validated semantic value has a source mapping");
        if mapping.kind != SourceMappingKind::Exact {
            return Ok(Undecided(UnavailableObservation));
        }
        let Some(operation) = state.operation.as_mut() else {
            return Ok(Undecided(state.unavailable));
        };
        let file = ProjectFile::new(
            self.rust.inner.project().root(),
            mapping.locator.path().as_path(),
        );
        if procedure.artifact().key().mount()
            != crate::analyzer::semantic::WorkspaceMountId::from_root(file.root())
        {
            return Ok(Undecided(UnavailableObservation));
        }
        let prepared = match prepare_value_type_barrier_source(
            &self.rust.inner,
            &mut state.syntax,
            &file,
            request,
        ) {
            Ok(prepared) => prepared,
            Err(reason) => return Ok(Undecided(reason)),
        };
        let revision_matches = value_type_barrier_source_matches(observation, &prepared);
        if !revision_matches
            || !self
                .rust
                .inner
                .source_matches_selected_native_content(&file, prepared.source())
        {
            return Ok(Undecided(UnavailableObservation));
        }
        let span = mapping.locator.anchor().span();
        let Some(expression) = prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)
        else {
            return Ok(Undecided(UnavailableObservation));
        };
        if expression.start_byte() != span.start_byte() as usize
            || expression.end_byte() != span.end_byte() as usize
            || expression.has_error()
            || expression.is_missing()
        {
            return Ok(Undecided(UnavailableObservation));
        }
        let condition = brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(
            expression,
            prepared.source(),
        );
        if condition != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always {
            match operation
                .rust_cfg_activation_for_caller_under_site_cfg(
                    file.rel_path(),
                    &condition,
                    request.cancellation,
                )
                .map_err(|error| SemanticProviderError::source_access(error.to_string()))?
            {
                Some((RustSelectedActivation::Active, false)) => {}
                None => return Ok(Undecided(Cancelled)),
                _ => return Ok(Undecided(IncompleteType)),
            }
        }
        let Some(name) = brokk_bifrost_rust::structural::expression_name_node(expression) else {
            return Ok(Undecided(UnknownType));
        };
        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            mapping.locator.path().as_str(),
            name.start_byte(),
            name.end_byte(),
        );
        let mut metrics = ResolutionBatchMetrics::default();
        let budget = ReceiverAnalysisBudget::default();
        let failure_key = (
            procedure
                .value_handle(observation.value())
                .expect("an observation value is live"),
            predicate,
            budget,
        );
        if state.budget_failures.contains(&failure_key) {
            state.budget_hits += 1;
            return Ok(Undecided(BUDGET_STOP));
        }
        state.native_type_lookups += 1;
        let answer = operation
            .resolve_rust_type_for_caller_bounded(
                file.rel_path(),
                &locator,
                budget,
                request.cancellation,
                &mut SelectedResolutionContextMetrics,
                &mut metrics,
            )
            .map_err(|error| SemanticProviderError::source_access(error.to_string()))?;
        let (decision, work) = match answer {
            BoundedResolution::Cancelled { work } => (Undecided(Cancelled), work),
            BoundedResolution::Exceeded { work, .. } => {
                state.budget_refusals += 1;
                state.budget_failures.insert(failure_key);
                (Undecided(BUDGET_STOP), work)
            }
            BoundedResolution::Unavailable { work, .. } => {
                (Undecided(UnavailableObservation), work)
            }
            BoundedResolution::Complete { value, work } => (
                match value {
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ) => self.classify_answers(
                        &mut **operation,
                        &mut state.types,
                        &mut state.syntax,
                        &answers,
                        predicate,
                        request,
                    )?,
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Missing(_),
                        ),
                    ) => Undecided(UnknownType),
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Cancelled(_),
                    ) => Undecided(Cancelled),
                    _ => Undecided(IncompleteType),
                },
                work,
            ),
        };
        request.budget.charge_work(SemanticWork {
            events: work.scope_nodes.saturating_add(work.hierarchy_order_steps),
            ..Default::default()
        });
        if !request
            .charge_execution_traversal(work.scope_nodes.saturating_add(work.hierarchy_order_steps))
        {
            return Ok(Undecided(BUDGET_STOP));
        }
        Ok(decision)
    }

    fn classify_answers(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        types: &mut HashMap<(ResolutionTypeRef, ValueTypePredicate), ValueTypeBarrierDecision>,
        syntax: &mut HashMap<ProjectFile, Arc<PreparedSyntaxTree>>,
        answers: &[SelectedRustReferenceAnswer<SelectedRustTypeProjection>],
        predicate: ValueTypePredicate,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
        for answer in answers {
            brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                self.analyzer,
                answer.resolution.binding().completion(),
                &[],
            );
        }
        let mut selection =
            brokk_bifrost_analysis::analyzer::native_points::BarrierValueTypeSelection::default();
        let mut selected = None;
        for answer in answers {
            if answer.resolution.binding().targets().len() > 1 {
                return Ok(Undecided(AmbiguousType));
            }
            if !answer.macro_expansion_gaps.is_empty() || !answer.generated_surface_gaps.is_empty()
            {
                return Ok(Undecided(IncompleteEnumSurface));
            }
            let ty = match selection.observe(&answer.resolution, None) {
                Ok(Some(ty)) => ty,
                Ok(None) => continue,
                Err(reason) => return Ok(Undecided(reason)),
            };
            if selected.is_none() {
                selected = Some((ty, &answer.projection));
            }
        }
        if let Err(reason) = selection.finish() {
            return Ok(Undecided(reason));
        }
        let Some((ty, projection)) = selected else {
            return Ok(Undecided(UnknownType));
        };
        if ty.indirection() != 0 {
            return Ok(ProvenNonMatch);
        }
        if let Some(decision) = types.get(&(ty, predicate)) {
            return Ok(*decision);
        }
        let decision = if let Some(intrinsic) = projection
            .intrinsic_types
            .iter()
            .find(|descriptor| descriptor.identity() == ty.identity())
        {
            if intrinsic.kind() == IntrinsicTypeKind::Primitive
                && match predicate {
                    ValueTypePredicate::IntrinsicBool => intrinsic.spelling() == "bool",
                    ValueTypePredicate::IntrinsicNumeric => matches!(
                        intrinsic.spelling(),
                        "i8" | "i16"
                            | "i32"
                            | "i64"
                            | "i128"
                            | "isize"
                            | "u8"
                            | "u16"
                            | "u32"
                            | "u64"
                            | "u128"
                            | "usize"
                            | "f16"
                            | "f32"
                            | "f64"
                            | "f128"
                    ),
                    ValueTypePredicate::FieldlessEnum => false,
                }
            {
                ProvenMatch
            } else {
                ProvenNonMatch
            }
        } else if let Some((_, definition)) = projection
            .nominal_types
            .iter()
            .find(|(identity, _)| *identity == ty.identity())
        {
            match definition {
                SelectedRustSourceDefinition::Unit(unit, _) => {
                    let prepared = match prepare_value_type_barrier_source(
                        &self.rust.inner,
                        syntax,
                        unit.source(),
                        request,
                    ) {
                        Ok(prepared) => prepared,
                        Err(reason) => return Ok(Undecided(reason)),
                    };
                    if !self
                        .rust
                        .inner
                        .source_matches_selected_native_content(unit.source(), prepared.source())
                    {
                        return Ok(Undecided(IncompleteType));
                    }
                    let ranges = {
                        let _frame = self.rust.retained_operation_read_frame(operation).map_err(
                            |error| SemanticProviderError::source_access(error.to_string()),
                        )?;
                        self.rust.ranges_limited(unit, 2)
                    };
                    let [range] = ranges.rows.as_slice() else {
                        return Ok(Undecided(IncompleteEnumSurface));
                    };
                    if !ranges.complete {
                        return Ok(Undecided(IncompleteEnumSurface));
                    }
                    let Some(mut node) = prepared
                        .tree()
                        .root_node()
                        .named_descendant_for_byte_range(range.start_byte, range.end_byte)
                    else {
                        return Ok(Undecided(IncompleteEnumSurface));
                    };
                    while !matches!(
                        node.kind(),
                        "enum_item" | "struct_item" | "union_item" | "trait_item" | "type_item"
                    ) {
                        let Some(parent) = node.parent() else {
                            return Ok(Undecided(IncompleteEnumSurface));
                        };
                        node = parent;
                    }
                    if node.kind() == "type_item" {
                        return Ok(Undecided(IncompleteType));
                    }
                    if !enum_attributes_are_source_preserving(node, prepared.source()) {
                        return Ok(Undecided(IncompleteEnumSurface));
                    }
                    if node.kind() != "enum_item" || predicate != ValueTypePredicate::FieldlessEnum
                    {
                        ProvenNonMatch
                    } else {
                        enum_surface(operation, unit.source(), node, prepared.source(), request)?
                    }
                }
                // Primitive identity is proved by the intrinsic descriptor above.
                // A universe entry without that descriptor supplies no source
                // declaration from which to prove either predicate.
                SelectedRustSourceDefinition::UniverseEntry => Undecided(IncompleteType),
                SelectedRustSourceDefinition::Lexical(_)
                | SelectedRustSourceDefinition::WithoutUnit { .. } => {
                    Undecided(IncompleteEnumSurface)
                }
            }
        } else {
            Undecided(IncompleteType)
        };
        if !matches!(decision, Undecided(reason) if reason.is_operational()) {
            types.insert((ty, predicate), decision);
        }
        Ok(decision)
    }
}

fn enum_surface(
    operation: &dyn RustSelectedOperation<'_>,
    file: &ProjectFile,
    node: tree_sitter::Node<'_>,
    source: &str,
    request: &mut SemanticRequest<'_>,
) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
    if node.has_error() || node.is_missing() || !enum_attributes_are_source_preserving(node, source)
    {
        return Ok(Undecided(IncompleteEnumSurface));
    }
    let Some(body) = node.child_by_field_name("body") else {
        return Ok(Undecided(IncompleteEnumSurface));
    };
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if request.cancellation.is_cancelled() {
            return Ok(Undecided(Cancelled));
        }
        request.budget.charge_work(SemanticWork {
            events: 1,
            ..Default::default()
        });
        if !request.charge_execution_traversal(1) {
            return Ok(Undecided(BUDGET_STOP));
        }
        if !enum_attributes_are_source_preserving(child, source) {
            return Ok(Undecided(IncompleteEnumSurface));
        }
        match child.kind() {
            "line_comment" | "block_comment" | "attribute_item" => continue,
            "enum_variant" => {}
            _ => return Ok(Undecided(IncompleteEnumSurface)),
        }
        let condition =
            brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(child, source);
        if condition != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always {
            match operation
                .rust_cfg_activation_for_caller_under_site_cfg(
                    file.rel_path(),
                    &condition,
                    request.cancellation,
                )
                .map_err(|error| SemanticProviderError::source_access(error.to_string()))?
            {
                Some((RustSelectedActivation::Active, false)) => {}
                None => return Ok(Undecided(Cancelled)),
                _ => return Ok(Undecided(IncompleteEnumSurface)),
            }
        }
        if child.child_by_field_name("name").is_none() {
            return Ok(Undecided(IncompleteEnumSurface));
        }
        if let Some(fields) = child.child_by_field_name("body") {
            if !matches!(
                fields.kind(),
                "ordered_field_declaration_list" | "field_declaration_list"
            ) {
                return Ok(Undecided(IncompleteEnumSurface));
            }
            let mut fields_cursor = fields.walk();
            for field in fields.named_children(&mut fields_cursor) {
                if !matches!(
                    field.kind(),
                    "line_comment" | "block_comment" | "attribute_item"
                ) {
                    return Ok(ProvenNonMatch);
                }
            }
        }
    }
    Ok(ProvenMatch)
}

// Attribute macros can replace the item. Built-in attributes and derive do
// not replace the enum's variant inventory. Unknown attributes stay undecided.
fn enum_attributes_are_source_preserving(node: tree_sitter::Node<'_>, source: &str) -> bool {
    brokk_bifrost_rust::syntax::outer_attributes(node).all(|item| {
        let Some(path) = item
            .named_child(0)
            .and_then(|attribute| attribute.named_child(0))
        else {
            return false;
        };
        matches!(
            path.utf8_text(source.as_bytes()),
            Ok("cfg"
                | "derive"
                | "repr"
                | "doc"
                | "allow"
                | "warn"
                | "deny"
                | "forbid"
                | "deprecated"
                | "must_use"
                | "non_exhaustive")
        )
    })
}

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::value_type_barriers::*;

    use crate::analyzer::semantic::SemanticBudget;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18694: Rust barrier discarded a selected binding stop")]
    fn selected_rust_barrier_binding_stop_reaches_policy_capture() {
        use brokk_bifrost_analysis::analyzer::{EvaluationExecution, capture_query_reads};
        use brokk_bifrost_store::analyzer::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason, SemanticId,
        };
        let source = "fn observe(_: bool) {} fn run(flag: bool) { observe(flag); }";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='barrier-stop'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let cancellation = CancellationToken::default();
        let factory = RustDefinitionOperationFactory::new(&rust, &cancellation).unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) =
            factory.open_for_test(&cancellation).unwrap()
        else {
            panic!("native operation must open")
        };
        let context = RustBarrierContext {
            analyzer: &rust,
            rust: &rust,
            state: CaptureScopedMemo::new(RefCell::new(RustBarrierState {
                operation: None,
                unavailable: IncompleteType,
                values: HashMap::default(),
                budget_failures: HashSet::default(),
                semantic_failures: HashSet::default(),
                distinct_values: HashSet::default(),
                budget_hits: 0,
                budget_refusals: 0,
                types: HashMap::default(),
                syntax: HashMap::default(),
                observation_hits: 0,
                observation_misses: 0,
                native_type_lookups: 0,
                budget_short_circuits: 0,
            })),
        };
        let start = source.rfind("flag").unwrap();
        let locator =
            SelectedSemanticLocator::for_reference_range("rust", "src/lib.rs", start, start + 4);
        for (reason, stopped) in [
            (
                ResolutionIncompleteReason::ReceiverBudgetExhausted(SemanticId::for_test(
                    "barrier budget",
                )),
                true,
            ),
            (
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                    "barrier content",
                )),
                false,
            ),
        ] {
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(mut answers),
                        ),
                    ),
                ..
            } = operation
                .resolve_rust_type_for_caller_bounded(
                    std::path::Path::new("src/lib.rs"),
                    &locator,
                    Default::default(),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    &mut ResolutionBatchMetrics::default(),
                )
                .unwrap()
            else {
                panic!("selected type answer must exist")
            };
            assert!(!answers.is_empty());
            answers[0]
                .resolution
                .combine_binding_completion(&ResolutionCompletion::incomplete([reason]));
            let mut budget = SemanticBudget::default();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let mut types = HashMap::default();
            let mut syntax = HashMap::default();
            let execution = Arc::new(EvaluationExecution::default());
            let _execution = execution.install();
            let (decision, receipt) = capture_query_reads(&rust, || {
                context
                    .classify_answers(
                        &mut *operation,
                        &mut types,
                        &mut syntax,
                        &answers,
                        ValueTypePredicate::IntrinsicBool,
                        &mut request,
                    )
                    .unwrap()
            });
            assert_eq!(decision, Undecided(IncompleteType));
            assert_eq!(!execution.verdict().is_content(), stopped);
            assert_eq!(receipt.publishable_keys().is_none(), stopped);
        }
    }

    #[test]
    #[hardwon("#14842: a barrier observation reopened a selected transaction on a syntax memo hit")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test-only SQL observer issues no answer reads"
    )]
    fn prepared_barrier_observation_opens_no_read_transaction() {
        use crate::analyzer::semantic::ObservationPhase;
        use brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='barrier_memo'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "fn sink(_: u8) {} pub fn probe() { sink(1u8); sink(2u8); }",
            )
            .build();
        let (workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.call_sites().len() == 2)
            .unwrap();
        let procedure = artifact.procedure_handle(procedure.id()).unwrap();
        let observations = procedure
            .semantics()
            .call_sites()
            .iter()
            .map(|call| {
                BarrierObservation::new(
                    procedure.point_handle(call.point).unwrap(),
                    call.arguments[0].value,
                    ObservationPhase::BeforeEffects,
                )
            })
            .collect::<Vec<_>>();
        assert_ne!(observations[0].value(), observations[1].value());
        let context = open(&rust, &cancellation).unwrap();

        let reads = Arc::new(AtomicUsize::new(0));
        let _subscription = subscribe_test_statements(
            &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rust.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap(),
            Arc::new({
                let reads = Arc::clone(&reads);
                move |sql| {
                    if sql == "BEGIN DEFERRED" {
                        reads.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }),
        );
        let expected = ObservedValueType::Named {
            canonical: "u8".to_owned(),
        };
        assert_eq!(
            context
                .observed_type(&observations[0], &mut request)
                .unwrap(),
            expected
        );
        assert_eq!(
            reads.swap(0, Ordering::Relaxed),
            0,
            "initial syntax-only observation opens no selected transaction"
        );
        assert_eq!(
            context
                .observed_type(&observations[1], &mut request)
                .unwrap(),
            expected
        );
        assert_eq!(
            reads.load(Ordering::Relaxed),
            0,
            "prepared syntax must not start another transaction"
        );
    }

    #[test]
    #[hardwon("#22898: a byte literal was observed as char")]
    fn byte_literal_is_not_observed_as_char() {
        use crate::analyzer::semantic::ObservationPhase;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='byte_barrier'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "fn sink<T>(_: T) {} pub fn probe() { sink('a'); sink(b'a'); }",
            )
            .build();
        let (workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.call_sites().len() == 2)
            .unwrap();
        let procedure = artifact.procedure_handle(procedure.id()).unwrap();
        let context = open(&rust, &cancellation).unwrap();
        let observed = procedure
            .semantics()
            .call_sites()
            .iter()
            .map(|call| {
                let observation = BarrierObservation::new(
                    procedure.point_handle(call.point).unwrap(),
                    call.arguments[0].value,
                    ObservationPhase::BeforeEffects,
                );
                context.observed_type(&observation, &mut request).unwrap()
            })
            .collect::<Vec<_>>();
        let char_type = ObservedValueType::Named {
            canonical: "char".to_owned(),
        };
        assert_eq!(observed[0], char_type);
        assert!(
            !matches!(observed[1], ObservedValueType::Named { .. }),
            "{:?}",
            observed[1]
        );
    }

    #[test]
    fn value_type_barrier_rust_grammar_and_native_identity_boundary() {
        let source = r#"
type AliasBool = bool;
struct Bool;
struct String;
enum State { Ready = 1, Done = 2 }
enum EmptyBodies { Tuple(), Record {} }
enum Payload { Unit, Data(u8) }
mod shadow {
    struct bool;
    fn run(shadowed: bool) { super::observe(shadowed); }
}
mod left { pub struct Ambiguous; }
mod right { pub struct Ambiguous; }
use left::*;
use right::*;
fn observe<T>(_: T) {}
fn run(flag: bool, alias: AliasBool, lookalike: Bool, state: State,
       empty: EmptyBodies, payload: Payload, string: String, ambiguous: Ambiguous,
       reference: &bool, container: Option<bool>) {
    observe(flag); observe(alias); observe(lookalike); observe(state);
    observe(empty); observe(payload); observe(string); observe(ambiguous);
    observe(reference); observe(container);
}
"#;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"barrier-boundary\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let cancellation = CancellationToken::default();
        let factory = RustDefinitionOperationFactory::new(&rust, &cancellation).unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) =
            factory.open_for_test(&cancellation).unwrap()
        else {
            panic!("native operation must be admitted");
        };
        let context = RustBarrierContext {
            analyzer: &rust,
            rust: &rust,
            state: CaptureScopedMemo::new(RefCell::new(RustBarrierState {
                operation: None,
                unavailable: IncompleteType,
                values: HashMap::default(),
                budget_failures: HashSet::default(),
                semantic_failures: HashSet::default(),
                distinct_values: HashSet::default(),
                budget_hits: 0,
                budget_refusals: 0,
                types: HashMap::default(),
                syntax: HashMap::default(),
                observation_hits: 0,
                observation_misses: 0,
                native_type_lookups: 0,
                budget_short_circuits: 0,
            })),
        };
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let mut types = HashMap::default();
        let mut syntax = HashMap::default();
        let mut failures = Vec::new();
        for (name, predicate, expected) in [
            (
                "shadowed",
                ValueTypePredicate::IntrinsicBool,
                ProvenNonMatch,
            ),
            ("flag", ValueTypePredicate::IntrinsicBool, ProvenMatch),
            ("alias", ValueTypePredicate::IntrinsicBool, ProvenMatch),
            (
                "lookalike",
                ValueTypePredicate::IntrinsicBool,
                ProvenNonMatch,
            ),
            ("state", ValueTypePredicate::FieldlessEnum, ProvenMatch),
            ("empty", ValueTypePredicate::FieldlessEnum, ProvenMatch),
            ("payload", ValueTypePredicate::FieldlessEnum, ProvenNonMatch),
            ("string", ValueTypePredicate::FieldlessEnum, ProvenNonMatch),
            (
                "ambiguous",
                ValueTypePredicate::IntrinsicBool,
                Undecided(AmbiguousType),
            ),
            (
                "reference",
                ValueTypePredicate::IntrinsicBool,
                ProvenNonMatch,
            ),
            (
                "container",
                ValueTypePredicate::IntrinsicBool,
                ProvenNonMatch,
            ),
        ] {
            let start = source.rfind(&format!("observe({name})")).unwrap() + "observe(".len();
            let locator = SelectedSemanticLocator::for_reference_range(
                "rust",
                "src/lib.rs",
                start,
                start + name.len(),
            );
            let answer = operation
                .resolve_rust_type_for_caller_bounded(
                    std::path::Path::new("src/lib.rs"),
                    &locator,
                    Default::default(),
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    &mut ResolutionBatchMetrics::default(),
                )
                .unwrap();
            let BoundedResolution::Complete {
                value:
                    SelectedRustCallerReferenceOutcome::Operation(
                        SelectedResolutionOperationOutcome::Native(
                            SelectedResolutionLocated::Found(answers),
                        ),
                    ),
                ..
            } = answer
            else {
                panic!("{name}: native type answer unavailable");
            };
            let decision = context
                .classify_answers(
                    &mut *operation,
                    &mut types,
                    &mut syntax,
                    &answers,
                    predicate,
                    &mut request,
                )
                .unwrap();
            if decision != expected {
                failures.push((name, decision, expected));
            }
        }
        // The grammar does not promise that a macro token tree is the complete
        // variant inventory, even when a macro could expand to unit variants.
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let generated = "enum Generated { variants!() }";
        let tree = parser.parse(generated, None).unwrap();
        let node = tree.root_node().named_child(0).unwrap();
        assert_eq!(
            enum_surface(
                &*operation,
                &fixture.file("src/lib.rs"),
                node,
                generated,
                &mut request
            )
            .unwrap(),
            Undecided(IncompleteEnumSurface)
        );
        assert!(
            failures.is_empty(),
            "native identity decisions: {failures:?}"
        );
    }

    #[test]
    fn observed_type_gates_reference_shapes_and_never_uses_trait_bounds_or_pollutes_classify() {
        use crate::analyzer::semantic::ObservationPhase;

        let source = r#"
enum Payload { Unit, Data(u8) }
struct LocalString;
trait MyTrait {}
fn observe<T>(_v: T) {}
pub fn probe<T: MyTrait>(
    s_ref: &str,
    b_ref: &bool,
    u_ref: &u8,
    mut_s: &mut str,
    raw_p: *const u8,
    arr: [u8; 4],
    func: fn(u8) -> u8,
    impl_t: impl MyTrait,
    generic_t: T,
    local_s: LocalString,
    payload: Payload,
) {
    let unannotated = s_ref;
    observe(s_ref);
    observe(b_ref);
    observe(u_ref);
    observe(mut_s);
    observe(raw_p);
    observe(arr);
    observe(func);
    observe(impl_t);
    observe(generic_t);
    observe(local_s);
    observe(unannotated);
    observe(payload);
}
"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='barrier_observed_c9'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let (workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.call_sites().len() == 12)
            .unwrap();
        let procedure = artifact.procedure_handle(procedure.id()).unwrap();
        let context = open(&rust, &cancellation).unwrap();
        let obs_for = |index: usize| {
            let call = &procedure.semantics().call_sites()[index];
            BarrierObservation::new(
                procedure.point_handle(call.point).unwrap(),
                call.arguments[0].value,
                ObservationPhase::BeforeEffects,
            )
        };

        assert_eq!(
            context.observed_type(&obs_for(0), &mut request).unwrap(),
            ObservedValueType::Named {
                canonical: "&str".to_owned(),
            },
            "&str remains Named(\"&str\")"
        );
        for (idx, label) in [(1, "&bool"), (2, "&u8"), (3, "&mut str"), (4, "*const u8")] {
            assert_eq!(
                context.observed_type(&obs_for(idx), &mut request).unwrap(),
                ObservedValueType::NonNamed(ValueShape::Pointer),
                "{label} must classify as NonNamed(Pointer)"
            );
        }
        assert_eq!(
            context.observed_type(&obs_for(5), &mut request).unwrap(),
            ObservedValueType::NonNamed(ValueShape::Array),
        );
        assert_eq!(
            context.observed_type(&obs_for(6), &mut request).unwrap(),
            ObservedValueType::NonNamed(ValueShape::Function),
        );
        for (idx, label) in [
            (7, "impl MyTrait"),
            (8, "T: MyTrait"),
            (9, "LocalString"),
            (10, "unannotated let"),
        ] {
            assert!(
                matches!(
                    context.observed_type(&obs_for(idx), &mut request).unwrap(),
                    ObservedValueType::Undecided(_)
                ),
                "{label} must stay Undecided"
            );
        }
        // Observing nominal/other types must not pollute `classify` caches for
        // a field-bearing enum (`Payload`).
        let _ = context.observed_type(&obs_for(11), &mut request).unwrap();
        assert_eq!(
            context
                .classify(
                    &obs_for(11),
                    ValueTypePredicate::FieldlessEnum,
                    &mut request
                )
                .unwrap(),
            ProvenNonMatch,
            "Payload enum must remain ProvenNonMatch for FieldlessEnum after observed_type"
        );
    }
}
