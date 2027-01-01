use crate::analyzer::rust::external_calls::{MethodSite, method_site};
use brokk_bifrost_analysis::analyzer::QueryScope;
use brokk_bifrost_analysis::analyzer::common::language_for_file;
use brokk_bifrost_analysis::analyzer::derivation_host::read_frame::OperationReadFrame;
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
use brokk_bifrost_analysis::analyzer::usages::reference_site::ResolvedReferenceSite;
use brokk_bifrost_analysis::analyzer::{
    AnalyzerQueryScope, CodeUnit, IAnalyzer, Language, ProjectFile, QueryToken,
};
use brokk_bifrost_analysis::hash::HashMap;
use brokk_bifrost_analysis::{CancellationToken, NavigationOperation, profiling};
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use std::sync::Arc;
use tree_sitter::Tree;

use brokk_bifrost_analysis::analyzer::usages::get_definition::*;

/// Batch-local handle table for receiver type facts so repeated external-call
/// proofs in the same Rust file reuse the first lookup without re-validating
/// the full source text. Not carried by `DefinitionLanguageCarry`
/// (`fills_are_self_receipted` remains `false`).
#[derive(Default)]
pub(crate) struct RustDefinitionState {
    rust_receiver_type_facts:
        HashMap<ProjectFile, crate::analyzer::rust::native_points::ReceiverFacts>,
}

impl brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLanguageState
    for RustDefinitionState
{
    fn retention_bytes(&self) -> Option<usize> {
        Some(brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(self))
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustDefinitionState {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::BudgetedValue;
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                ProjectFile,
                crate::analyzer::rust::native_points::ReceiverFacts,
            )>(self.rust_receiver_type_facts.capacity())
            + self
                .rust_receiver_type_facts
                .iter()
                .map(|(file, facts)| {
                    let unbudgeted = match facts {
                        BudgetedValue::Retained(_) => 0,
                        BudgetedValue::RequestOwned { value, .. } => {
                            let control = std::mem::size_of::<
                                Option<brokk_bifrost_core::retention_budget::AllocationCharge>,
                            >() + 2 * std::mem::size_of::<usize>();
                            value.retained_bytes().saturating_add(control)
                        }
                    };
                    file.retained_bytes() + unbudgeted
                })
                .sum::<usize>()
    }
}

impl RustDefinitionState {
    pub(crate) fn rust_receiver_type_facts(
        &mut self,
        file: &ProjectFile,
        fill: impl FnOnce() -> crate::analyzer::rust::native_points::ReceiverFacts,
    ) -> crate::analyzer::rust::native_points::ReceiverFacts {
        self.rust_receiver_type_facts
            .entry(file.clone())
            .or_insert_with(fill)
            .clone()
    }
}

/// The exact external-call proof the Rust dispatch asks for when a call's
/// forward outcome found no workspace target. Everything in it is a function
/// of the caller's window and the call site.
#[derive(Debug, Clone)]
pub struct RustExactProofRequest {
    pub(crate) site: ResolvedReferenceSite,
    pub(crate) model_receiver_fallback: bool,
}

/// What an exact external-call proof relied on. The producer that selects the
/// callee sets it; nothing downstream infers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RustExternalBasis {
    /// An active semantic-model declaration selected the callable.
    ModelDeclared,
    /// The resolver proved the callable external without a model declaration,
    /// such as an unmodeled `std` path.
    ResolverExact,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RustExactProof {
    pub proof: ExactExternalCallProof,
    pub identity: brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    pub basis: RustExternalBasis,
}
impl RustExactProof {
    pub(crate) fn into_imported_external_callee(
        self,
    ) -> brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee {
        brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee::proven(
            self.proof,
            self.identity,
        )
    }

    pub fn new(
        (proof, identity): (
            ExactExternalCallProof,
            brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
        ),
        basis: RustExternalBasis,
    ) -> Self {
        Self {
            proof,
            identity,
            basis,
        }
    }
}

fn rust_external_boundary(
    message: String,
    identity: &brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    basis: RustExternalBasis,
    reference: Option<ResolvedReferenceSite>,
) -> DefinitionLookupOutcome {
    let mut answer = boundary_unchecked(
        message,
        UnindexedClaim::external_boundary(identity.owner_fqn(), ClaimSubjectRole::Any),
    );
    answer.diagnostics[0].kind = match basis {
        RustExternalBasis::ModelDeclared => "rust_model_backed_external_callable",
        RustExternalBasis::ResolverExact => "rust_exact_external_callable",
    }
    .into();
    answer.reference = reference;
    answer
}

/// Run the exact external-call proof of `request` on `operation`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_exact_rust_external_call<'a, 'selection>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    request: &RustExactProofRequest,
    syntax: MethodSite<'_>,
    state: &mut RustDefinitionState,
    cancellation: Option<&CancellationToken>,
    factory: &crate::analyzer::rust::native_points::RustDefinitionOperationFactory<'a>,
    operation: &mut dyn RustSelectedOperation<'selection>,
    evaluated: &mut Vec<(
        ProjectFile,
        brokk_bifrost_core::analyzer::structural::facts::Span,
    )>,
) -> Option<RustExactProof> {
    crate::analyzer::rust::external_calls::resolve_exact_rust_external_call_with_operation(
        analyzer,
        token,
        file,
        source,
        tree,
        &request.site,
        syntax,
        || {
            if !request.model_receiver_fallback {
                return None;
            }
            let callee =
                crate::analyzer::rust::external_calls::call_path_for_site(tree, &request.site)?;
            (callee.kind() == "field_expression").then(|| {
                state.rust_receiver_type_facts(file, || {
                    crate::analyzer::rust::native_points::ReceiverFactsRequest::new(
                        analyzer,
                        cancellation,
                    )
                    .for_proof_source(
                        analyzer,
                        factory.rust_analyzer(),
                        file,
                        source,
                        tree,
                    )
                })
            })
        },
        cancellation,
        factory,
        operation,
        evaluated,
    )
}

/// Attach exact call evidence, replacing only the callable member focus
/// with the external boundary established by that proof.
pub(crate) fn apply_exact_rust_external_proof(
    outcome: &mut DefinitionLookupOutcome,
    evidence: &mut CallEvidence,
    site: &ResolvedReferenceSite,
    tree: &Tree,
    syntax: MethodSite<'_>,
    RustExactProof {
        proof,
        identity,
        basis,
    }: RustExactProof,
    glob_route: Option<&str>,
) -> bool {
    // Call evidence describes the containing call, but owner and generic-argument
    // navigation must retain the native type answer rather than the callable.
    let member = match syntax {
        MethodSite::Operand(_) => syntax.function(tree, site),
        // Existing path, derive and binder proofs use the primary tree.
        _ => MethodSite::Primary.function(tree, site),
    }
    .and_then(|callee| {
        brokk_bifrost_core::analyzer::structural::adapter_helpers::terminal_callee_leaf(
            callee,
            brokk_bifrost_rust::structural::callee_spine_step,
        )
    });
    // Byte/line selection can cover only the ASCII prefix of a Unicode
    // identifier. The exact proof already accepts such contained focuses.
    let replaces_outcome = member.is_some_and(|member| {
        member.start_byte() <= site.focus_start_byte
            && site.focus_start_byte < site.focus_end_byte
            && site.focus_end_byte <= member.end_byte()
    });
    if replaces_outcome {
        // The glob's module path is the witness that the glob route, not the
        // call's spelling, selected the callable.
        let message = match glob_route {
            Some(route) => format!(
                "`{}` is a resolver-proven external Rust callable bound by the glob import `use {route}::*`",
                proof.canonical_callee()
            ),
            None => format!(
                "`{}` is a resolver-proven external Rust callable",
                proof.canonical_callee()
            ),
        };
        *outcome = rust_external_boundary(message, &identity, basis, outcome.reference.take());
        let mut reference = outcome.reference.take().unwrap_or_else(|| site.clone());
        reference.text = proof.canonical_callee().to_owned();
        outcome.reference = Some(reference);
    }
    evidence.call_application = proof.call_application();
    evidence.dispatch_extensibility = proof.dispatch_extensibility();
    evidence.exact_external_call = Some(proof);
    evidence.external_callee_identity = Some(identity);
    replaces_outcome
}

/// The exact call proof for a member that a proven built-in derive supplies
/// (#11325), when that member is the answer's only boundary.
///
/// The resolver names the standard trait item in a `rust_builtin_derive_member`
/// reason only after proving every derive name of the owner is the prelude's
/// built-in derive, so the derived impl is the one selected and its trait item
/// is the callee. Any other diagnostic is a reason the resolver could not
/// discharge, so the answer stays the resolver's own.
fn builtin_derive_member_proof(
    outcome: &DefinitionLookupOutcome,
    receiver_call: bool,
) -> Option<RustExactProof> {
    if !outcome.definitions.is_empty()
        || outcome.status != DefinitionLookupStatus::UnresolvableImportBoundary
    {
        return None;
    }
    let mut member = None;
    for diagnostic in &outcome.diagnostics {
        match diagnostic.kind.as_str() {
            "rust_builtin_derive_member" if member.is_none() => {
                member = Some(diagnostic.message.as_str());
            }
            // The generic boundary diagnostic the named reason is reported in.
            "unindexed_import_boundary" => {}
            _ => return None,
        }
    }
    let evidence: serde_json::Value = serde_json::from_str(member?)
        .expect("a built-in derive member reason carries JSON evidence");
    let field = |name: &str| {
        evidence[name]
            .as_str()
            .unwrap_or_else(|| panic!("built-in derive member evidence names its {name}"))
    };
    let (module, trait_, member) = (field("module"), field("trait"), field("member"));
    let arity = u32::try_from(
        evidence["arity"]
            .as_u64()
            .expect("built-in derive member evidence states its arity"),
    )
    .expect("a reviewed trait item arity fits u32");
    let receiver = evidence["receiver"]
        .as_bool()
        .expect("built-in derive member evidence states its receiver");
    let owner = format!("core.{module}.{trait_}");
    let proof = if receiver_call {
        // The derived impl is the type's only impl of the trait, so the
        // receiver call selects exactly this item.
        ExactExternalCallProof::rust_bound_external_member(&owner, member, arity)
    } else {
        // A path call writes the receiver, if any, as its first argument.
        ExactExternalCallProof::rust_external_call(
            format!("core::{module}::{trait_}::{member}"),
            arity + u32::from(receiver),
        )
    };
    Some(RustExactProof::new(
        (
            proof,
            brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
                Language::Rust,
                owner,
                member,
            ),
        ),
        RustExternalBasis::ResolverExact,
    ))
}

impl<'a: 'selection, 'factory, 'selection, 'borrow>
    RustDefinitionBatchOperation<'a, 'factory, 'selection, 'borrow>
{
    fn selected_macro_identity(
        &mut self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        token: QueryToken<'_>,
        cancellation: &CancellationToken,
    ) -> Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity> {
        use brokk_bifrost_core::analyzer::carried_context::{
            RustProducerDimension, charge_rust_producer_work,
        };
        let (Some(factory), Some(operation)) = self.resolver_parts() else {
            return None;
        };
        let identity: brokk_bifrost_analysis::analyzer::store::Result<_> = (|| {
            let _frame = factory.operation_read_frame(operation)?;
            let outcome = operation.standard_macro_identity(
                file.rel_path(),
                syntax,
                cancellation,
                &mut |statements| {
                    !cancellation.is_cancelled()
                        && charge_rust_producer_work(
                            RustProducerDimension::InventoryStatements,
                            statements,
                        )
                },
                &mut |root, expected| {
                    factory.rust_analyzer().standard_macro_root_prelude(
                        token,
                        &ProjectFile::new(file.root(), root),
                        expected,
                    )
                },
                &mut || {
                    factory
                        .rust_analyzer()
                        .missing_standard_macro_prelude_root(file, cancellation)
                },
            )?;
            if let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(
                ref resolved,
            ) = outcome
                && !matches!(
                    resolved,
                    brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::NotStandard
                        | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::LocallyBound
                        | brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Route(
                                brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled
                            )
                        )
                )
                && let Err(error) = factory.rust_analyzer().record_standard_macro_ownership(
                    Some(token),
                    file,
                    cancellation,
                    !operation.inventory().has_unstaged_workspace_scope(),
                )
            {
                return Ok(
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(
                        brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Route(
                                error,
                            ),
                        ),
                    ),
                );
            }
            Ok(outcome)
        })();
        if cancellation.is_cancelled() {
            brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
            );
            return None;
        }
        match identity {
            Ok(
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Native(
                    identity,
                ),
            ) => Some(identity),
            Ok(
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Cancelled(
                    _,
                ),
            ) => {
                brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                );
                None
            }
            Ok(
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Stale(
                    _,
                )
                | brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome::Unavailable(
                    _,
                ),
            ) => {
                brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ConversionSelectionUnavailable), scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                Some(
                    brokk_bifrost_rust::macro_matcher::StandardMacroIdentity::Unknown(
                        brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown::Route(
                            brokk_bifrost_rust::graph_support::RustCargoRouteError::Unavailable,
                        ),
                    ),
                )
            }
            Err(error) if error.is_cancelled() => {
                cancellation.cancel();
                brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                );
                None
            }
            Err(error) => {
                brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(error),
                );
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exact_proof(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
        request: &RustExactProofRequest,
        syntax: MethodSite<'_>,
        state: &mut RustDefinitionState,
        cancellation: Option<&CancellationToken>,
        evaluated: &mut Vec<(
            ProjectFile,
            brokk_bifrost_core::analyzer::structural::facts::Span,
        )>,
    ) -> Option<RustExactProof> {
        let (Some(factory), Some(operation)) = self.resolver_parts() else {
            return None;
        };
        prove_exact_rust_external_call(
            analyzer,
            token,
            file,
            source,
            tree,
            request,
            syntax,
            state,
            cancellation,
            factory,
            operation,
            evaluated,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn glob_external_proof(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
        site: &ResolvedReferenceSite,
        cancellation: Option<&CancellationToken>,
    ) -> Option<(RustExactProof, String)> {
        let (Some(factory), Some(operation)) = self.resolver_parts() else {
            return None;
        };
        crate::analyzer::rust::external_calls::resolve_rust_glob_external_call_with_operation(
            analyzer,
            token,
            file,
            source,
            tree,
            site,
            cancellation,
            factory,
            operation,
        )
    }
}

fn postprocess_rust_definition<'a: 'selection, 'factory, 'selection, 'borrow>(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    mut rust_definition_batch: Option<
        &mut RustDefinitionBatchOperation<'a, 'factory, 'selection, 'borrow>,
    >,
    request_index: Option<usize>,
) -> BoundedResolution<(DefinitionLookupOutcome, CallEvidence)> {
    let analyzer = context.analyzer;
    let file = query.file;
    let source = query.source;
    let tree = query.tree;
    let site = query.site;
    let cancellation = query.cancellation;
    let (resolution, mut evidence, selection) = match rust_definition_batch.as_mut() {
        Some(batch) => batch.resolve(query, request_index),
        None => {
            crate::analyzer::rust::native_points::resolve_rust_definition_bounded_with_evidence(
                query,
            )
        }
    };
    let work = resolution.work();
    let (mut outcome, stop) = match resolution {
        BoundedResolution::Complete { value, .. } => (value, None),
        BoundedResolution::Exceeded { limit, work } => (
            exceeded_budget(
                limit,
                format!(
                    "Rust definition resolution exceeded its {} budget",
                    limit.as_str()
                ),
            ),
            Some(BoundedResolution::Exceeded { limit, work }),
        ),
        BoundedResolution::Unavailable { reason, work } => (
            diagnostic_outcome(
                DefinitionLookupStatus::Unavailable,
                "rust_input_unavailable",
                format!("Rust definition input unavailable: {reason}"),
            ),
            Some(BoundedResolution::Unavailable { reason, work }),
        ),
        BoundedResolution::Cancelled { work } => (
            cancelled("Rust definition resolution was cancelled"),
            Some(BoundedResolution::Cancelled { work }),
        ),
    };
    use crate::analyzer::rust::native_points::{
        RustIncompleteReasonClass, classify_rust_incomplete_reason,
    };
    use brokk_bifrost_resolution::resolution::model::{
        ResolutionCompletion, ResolutionIncompleteReason, RustOpenBoundaryKind,
        RustOpenBoundaryProvenance,
    };
    // Only a selected method stopped solely at the standard unindexed
    // boundary may gain a new proof from an embedded expression.
    let boundary = stop.is_none()
        && selection.unproven_method_site
        && outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary
        && outcome.definitions.is_empty()
        && outcome.lexical_definition.is_none()
        && outcome.modeled_definitions.is_empty()
        && outcome.selection_reason.is_none()
        && outcome
            .incomplete_evidence
            .as_ref()
            .is_some_and(|evidence| {
                let ResolutionCompletion::Incomplete(reasons) = &evidence.completion else {
                    return false;
                };
                evidence.reasons.is_empty()
                    && evidence.snapshot_stops.is_empty()
                    && evidence.frozen_reasons.is_empty()
                    && !reasons.is_empty()
                    && reasons.iter().all(|reason| {
                        matches!(
                            classify_rust_incomplete_reason(reason, &[]),
                            RustIncompleteReasonClass::ExternalBoundary(_)
                        ) && matches!(
                            reason,
                            ResolutionIncompleteReason::OpenBoundary {
                                provenance: Some(RustOpenBoundaryProvenance {
                                    kind: RustOpenBoundaryKind::StdPrelude,
                                    ..
                                }),
                                ..
                            }
                        )
                    })
            });
    let mut backing = None;
    let syntax = method_site(
        &query,
        context.token,
        boundary,
        &mut backing,
        |syntax, cancel| {
            rust_definition_batch.as_mut()?.selected_macro_identity(
                file,
                syntax,
                context.token,
                cancel,
            )
        },
    );
    let function = tree.and_then(|tree| syntax.function(tree, site));
    let rust_receiver_call = function.is_some_and(|callee| callee.kind() == "field_expression");
    let has_no_workspace_target = outcome.definitions.is_empty()
        && (rust_receiver_call || outcome.lexical_definition.is_none());
    let has_external_call_shape = function.is_some_and(|callee| {
        matches!(
            callee.kind(),
            "field_expression" | "scoped_identifier" | "generic_function"
        )
    });
    let should_try_model_receiver_fallback = has_no_workspace_target
        && matches!(
            outcome.status,
            DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::UnresolvableImportBoundary
                | DefinitionLookupStatus::Incomplete
        )
        && has_external_call_shape;
    let should_try_exact_rust_external_call =
        (rust_receiver_call && has_no_workspace_target) || should_try_model_receiver_fallback;
    // A bare call whose selected answer stopped only at unindexed imports
    // (the `unindexed_import_boundary` diagnostic) may name an external
    // free function through a glob import (#9949).
    let should_try_glob_external_call = !should_try_exact_rust_external_call
        && outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary
        && outcome.definitions.is_empty()
        && outcome.lexical_definition.is_none()
        && outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND)
        && tree.is_some_and(|tree| {
            crate::analyzer::rust::external_calls::call_path_for_site(tree, site)
                .is_some_and(|callee| callee.kind() == "identifier")
        });
    // Built-in derives keep their own primary-tree classification.
    let derived = tree.and_then(|tree| {
        builtin_derive_member_proof(
            &outcome,
            MethodSite::Primary
                .function(tree, site)
                .is_some_and(|node| node.kind() == "field_expression"),
        )
    });
    let mut glob_route = None;
    let mut evaluated_binders = Vec::new();
    let exact = if derived.is_some() {
        derived
    } else if should_try_exact_rust_external_call {
        tree.and_then(|tree| {
            let token = context.token;
            let batch = rust_definition_batch.as_mut()?;
            let proof = RustExactProofRequest {
                site: site.clone(),
                model_receiver_fallback: should_try_model_receiver_fallback,
            };
            batch.exact_proof(
                analyzer,
                token,
                file,
                source,
                tree,
                &proof,
                syntax,
                context.language_state::<RustDefinitionState>(),
                cancellation,
                &mut evaluated_binders,
            )
        })
    } else if should_try_glob_external_call {
        tree.and_then(|tree| {
            let (proof, route) = rust_definition_batch.as_mut()?.glob_external_proof(
                analyzer,
                context.token,
                file,
                source,
                tree,
                site,
                cancellation,
            )?;
            glob_route = Some(route);
            Some(proof)
        })
    } else {
        None
    };
    let exact = exact.or_else(|| {
        selection.boundary_coordinates.as_ref()?;
        let tree = tree?;
        let callee = crate::analyzer::rust::external_calls::call_path_for_site(tree, site)?;
        if callee.kind() != "identifier" { return None; }
        let batch = rust_definition_batch.as_mut()?;
        let (factory, operation) = batch.resolver_parts();
        let file_evidence = brokk_bifrost_analysis::analyzer::languages::ExternalCalleeFileEvidence::default();
        let external_site = brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite {
            source, tree, callee_start_byte: callee.start_byte(), file_evidence: &file_evidence,
        };
        crate::analyzer::rust::expand_rust_imported_external_callee_binder_only_proof_recording_with_operation(
            analyzer, file, "", Some(&external_site), factory?, operation?, Some(&mut evaluated_binders),
        )
    });
    let exact = exact.or_else(|| {
        let groups = selection.boundary_coordinates.as_ref()?;
        let batch = rust_definition_batch.as_mut()?;
        let (_, operation) = batch.resolver_parts();
        let active_cancellation = cancellation.cloned().unwrap_or_default();
        brokk_bifrost_core::profile_count!("rust_reexport_terminal.definition_reuse", 1);
        crate::analyzer::rust::external_calls::selected_external_import_proof(
            &query,
            groups,
            operation?,
            &active_cancellation,
            &evaluated_binders,
        )
    });
    let proved = exact.is_some();
    let replaced = if let Some(exact) = exact {
        // Replacing a method boundary must preserve the caller's cfg condition.
        // A turbofish method (`s.parse::<u32>()`) is a `generic_function`
        // around the field expression the exact proof unwraps.
        let method_call = function.is_some_and(|callee| {
            brokk_bifrost_rust::structural::call_function_target(callee).kind()
                == "field_expression"
        });
        let condition = if method_call && selection.unproven_method_site {
            outcome
                .diagnostics
                .iter()
                .find(|d| d.kind == "conditional_cfg")
                .cloned()
        } else {
            None
        };
        let replaced = apply_exact_rust_external_proof(
            &mut outcome,
            &mut evidence,
            site,
            tree.expect("an exact Rust call proof requires parsed syntax"),
            syntax,
            exact,
            glob_route.as_deref(),
        );
        if replaced {
            outcome.diagnostics.extend(condition);
        }
        replaced
    } else {
        false
    };
    if let Some(stop) = stop
        && !replaced
    {
        return stop;
    }
    // Only now: the exact proofs above start from the unguarded boundary. A
    // call one of them proved keeps its claim and its evidence together.
    let mut answer = BoundedResolution::Complete {
        value: outcome,
        work,
    };
    if selection.unproven_method_site && !proved {
        answer =
            crate::analyzer::rust::native_points::guard_external_method_boundary(&query, answer);
    }
    answer.map(|outcome| (hold_rust_answer_to_its_proof(outcome), evidence))
}

enum RustBatchFactory<'a, 'factory> {
    Owned(crate::analyzer::rust::native_points::RustDefinitionOperationFactory<'a>),
    Borrowed(&'factory crate::analyzer::rust::native_points::RustDefinitionOperationFactory<'a>),
}
impl<'a> std::ops::Deref for RustBatchFactory<'a, '_> {
    type Target = crate::analyzer::rust::native_points::RustDefinitionOperationFactory<'a>;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(factory) => factory,
            Self::Borrowed(factory) => factory,
        }
    }
}

pub(crate) fn definition_batch_resolver<'a>(
    analyzer: &'a dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>> {
    let cancellation = cancellation.cloned().unwrap_or_default();
    let factory = crate::analyzer::rust::native_points::RustDefinitionOperationFactory::new(
        analyzer,
        &cancellation,
    )?;
    Some(Box::new(RustDefinitionBatchOperation {
        factory: RustBatchFactory::Owned(factory),
        operation: None,
        borrowed_operation: None,
        reuse_disabled: false,
        precomputed: Vec::new(),
    }))
}

pub(crate) fn resolve_definition_with_evidence(
    query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
) -> BoundedResolution<(DefinitionLookupOutcome, CallEvidence)> {
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let mut context = DefinitionBatchContext::new(query.analyzer, scope.token());
    let cancel = query.cancellation.cloned().unwrap_or_default();
    let mut batch = crate::analyzer::rust::native_points::RustDefinitionOperationFactory::new(
        query.analyzer,
        &cancel,
    )
    .map(|factory| RustDefinitionBatchOperation {
        factory: RustBatchFactory::Owned(factory),
        operation: None,
        borrowed_operation: None,
        reuse_disabled: false,
        precomputed: Vec::new(),
    });
    postprocess_rust_definition(query, &mut context, batch.as_mut(), None)
}

impl<'a: 'selection, 'factory, 'selection, 'borrow> DefinitionBatchResolver<'a>
    for RustDefinitionBatchOperation<'a, 'factory, 'selection, 'borrow>
{
    #[cfg(any(test, feature = "test-support"))]
    fn retains_selected_operation(&self) -> bool {
        self.operation.is_some() || self.borrowed_operation.is_some()
    }

    fn prepare_conversion_proofs(
        &mut self,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
        if self.operation.is_none() && self.borrowed_operation.is_none() && !self.reuse_disabled {
            let opened = match self.factory.open(cancellation) {
                Ok(opened) => opened,
                Err(error) => {
                    self.reuse_disabled = true;
                    return Err(error);
                }
            };
            match opened {
                SelectedOperationOpenOutcome::Ready(mut operation) => {
                    operation.release_rust_operation_activity();
                    self.operation = Some(operation);
                }
                SelectedOperationOpenOutcome::Cancelled => {
                    self.reuse_disabled = true;
                    brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                    );
                }
                SelectedOperationOpenOutcome::Unavailable(_)
                | SelectedOperationOpenOutcome::Stale(_) => {
                    // The caller may not need macro identity. A consuming
                    // proof records this stop inside its own memo capture.
                    self.reuse_disabled = true;
                }
            }
        }
        Ok(())
    }

    fn make_file_operation_dormant(&mut self) {
        if let Some(operation) = self.operation.as_mut() {
            operation.prune_dormant_operation_memos();
            operation.release_rust_operation_activity();
        }
    }

    fn standard_macro_identity(
        &mut self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        token: QueryToken<'_>,
        cancellation: &CancellationToken,
        _budget: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget,
    ) -> std::result::Result<
        Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>,
        brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetExceeded,
    > {
        Ok(self.selected_macro_identity(file, syntax, token, cancellation))
    }

    fn expand_imported_external_callee(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    > {
        if self.operation.is_none() && self.borrowed_operation.is_none() && !self.reuse_disabled {
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
            use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
            match self.factory.open(&cancellation) {
                Ok(SelectedOperationOpenOutcome::Ready(operation)) => {
                    self.operation = Some(operation);
                }
                // No selected resolution is the same as absent resolver parts: no expansion.
                Ok(SelectedOperationOpenOutcome::Unavailable(_)) => return Ok(None),
                // The caller marks the call cancelled or incomplete only on a cause, so an
                // open that could not finish must not read as an absent expansion.
                Ok(SelectedOperationOpenOutcome::Cancelled) => {
                    return Err(DerivationExecutionCause::Cancelled);
                }
                Ok(SelectedOperationOpenOutcome::Stale(_)) => {
                    return Err(DerivationExecutionCause::Snapshot);
                }
                Err(_) => return Err(DerivationExecutionCause::Provider),
            }
        }
        let (factory, operation) = self.resolver_parts();
        let (Some(factory), Some(operation)) = (factory, operation) else {
            return Ok(None);
        };
        // Rust's expansion has no refusal of its own: an unproven attempt is no expansion,
        // as in the language hook.
        Ok(
            crate::analyzer::rust::expand_rust_imported_external_callee_attempt_with_operation(
                analyzer,
                file,
                callee_text,
                site,
                factory,
                operation,
            )
            .into_value(),
        )
    }
    fn retain_file_operation(&mut self) {
        if let Some(operation) =
            retained_operation(&mut self.borrowed_operation, &mut self.operation)
        {
            operation.inventory().clear_site_row_memo_for_file_window();
        }
    }

    fn release_file_operation(&mut self) {
        self.operation = None;
        self.precomputed.clear();
    }

    // Pooled readers remain reusable across independent store reads.
    fn release_before_store_read(&mut self) {}

    fn enter_dependent_read_frame(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<OperationReadFrame<'_>>> {
        match self.borrowed_operation.as_deref() {
            Some(operation) => Some(self.factory.operation_read_frame(operation)),
            None => self
                .operation
                .as_deref()
                .map(|operation| self.factory.operation_read_frame(operation)),
        }
        .transpose()
    }

    fn precompute(
        &mut self,
        analyzer: &dyn IAnalyzer,
        context: &mut DefinitionBatchContext<'_, '_>,
        requests: &[DefinitionLookupRequest],
        cancellation: Option<&CancellationToken>,
    ) {
        // A retained resolver serves many batches. Slots belong to one batch,
        // so none survives into the next, whichever exit that batch takes.
        self.precomputed.clear();
        precompute_rust_call_target_batch(analyzer, context, requests, cancellation, self);
        #[cfg(test)]
        PRECOMPUTED_SLOTS_FOR_TEST.with(|slots| {
            *slots.borrow_mut() = self.precomputed.iter().map(Option::is_some).collect();
        });
    }
    fn resolve_definition_dispatch(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        _token: QueryToken<'_>,
        context: &mut DefinitionBatchContext<'a, '_>,
        request: &DefinitionLookupRequest,
        source: &Arc<str>,
        tree: &Option<Tree>,
        site: &ResolvedReferenceSite,
        _operation: Option<NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        _go_session: Option<&ResolutionSession>,
        request_index: Option<usize>,
    ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
        let query = brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer,
            file: &request.file,
            source,
            tree: tree.as_ref(),
            site,
            budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation,
        };
        std::ops::ControlFlow::Continue(definition_resolution_from_bounded(
            postprocess_rust_definition(query, context, Some(self), request_index),
            Language::Rust,
            brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver::definition_authority(&crate::analyzer::rust::RustSupport),
        ))
    }
}

pub(crate) struct RustDefinitionBatchOperation<'analyzer, 'factory, 'selection, 'borrow> {
    factory: RustBatchFactory<'analyzer, 'factory>,
    operation: Option<Box<dyn RustSelectedOperation<'selection> + 'selection>>,
    borrowed_operation: Option<&'borrow mut dyn RustSelectedOperation<'selection>>,
    reuse_disabled: bool,
    /// Answers prepared for the current batch, indexed by the request's
    /// position in that batch. A slot belongs to its request alone.
    precomputed: Vec<Option<crate::analyzer::rust::native_points::RustDefinitionLookup>>,
}

/// The operation a batch holds: the caller's borrowed one, else its own.
fn retained_operation<'operation, 'selection, 'borrow>(
    borrowed: &'operation mut Option<&'borrow mut dyn RustSelectedOperation<'selection>>,
    owned: &'operation mut Option<Box<dyn RustSelectedOperation<'selection> + 'selection>>,
) -> Option<&'operation mut dyn RustSelectedOperation<'selection>> {
    match borrowed.as_deref_mut() {
        Some(operation) => Some(operation),
        None => owned
            .as_deref_mut()
            .map(|operation| -> &mut dyn RustSelectedOperation<'selection> { operation }),
    }
}

impl<'analyzer: 'selection, 'factory, 'selection, 'borrow>
    RustDefinitionBatchOperation<'analyzer, 'factory, 'selection, 'borrow>
{
    fn resolver_parts<'operation>(
        &'operation mut self,
    ) -> (
        Option<
            &'operation crate::analyzer::rust::native_points::RustDefinitionOperationFactory<
                'analyzer,
            >,
        >,
        Option<&'operation mut dyn RustSelectedOperation<'selection>>,
    ) {
        if self.reuse_disabled {
            (None, None)
        } else {
            (
                Some(&self.factory),
                retained_operation(&mut self.borrowed_operation, &mut self.operation),
            )
        }
    }

    fn precompute(
        &mut self,
        queries: Vec<brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>>,
        request_indices: &[usize],
        request_count: usize,
        cancellation: &CancellationToken,
    ) {
        assert_eq!(queries.len(), request_indices.len());
        self.precomputed = std::iter::repeat_with(|| None)
            .take(request_count)
            .collect();
        if self.reuse_disabled {
            return;
        }
        if self.operation.is_none() && self.borrowed_operation.is_none() {
            match self.factory.open(cancellation) {
                Ok(
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(
                        operation,
                    ),
                ) => {
                    self.operation = Some(operation);
                },
                outcome => {
                    self.reuse_disabled = true;
                    let failure =
                        crate::analyzer::rust::native_points::rust_definition_operation_open_failure(outcome);
                    for (request_index, query) in request_indices.iter().copied().zip(queries) {
                        self.precomputed[request_index] = Some((
                            crate::analyzer::rust::native_points::resolve_rust_definition_open_failure_for_batch(
                                query,
                                &failure,
                            ),
                            CallEvidence::default(),
                            Default::default(),
                        ));
                    }
                    return;
                }
            }
        }
        let results = self.factory.resolve_many(
            retained_operation(&mut self.borrowed_operation, &mut self.operation)
                .expect("ready Rust batch operation is retained"),
            &queries,
            cancellation,
        );
        assert_eq!(results.len(), request_indices.len());
        for (request_index, result) in request_indices.iter().copied().zip(results) {
            self.precomputed[request_index] = result;
        }
        if has_native_store_fault(self.precomputed.iter().flatten()) {
            self.retire_operation();
        }
    }

    /// Stop reusing the selected operation after the store reported a stale or
    /// failed read. Prepared slots stay: they hold the answers, including the
    /// faulted ones, that their requests are owed.
    fn retire_operation(&mut self) {
        self.operation = None;
        self.borrowed_operation.take();
        self.reuse_disabled = true;
    }

    fn resolve(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
        request_index: Option<usize>,
    ) -> crate::analyzer::rust::native_points::RustDefinitionLookup {
        if let Some(precomputed) = request_index
            .and_then(|index| self.precomputed.get_mut(index))
            .and_then(Option::take)
        {
            return precomputed;
        }
        self.resolve_unprepared(query)
    }

    fn resolve_unprepared(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> crate::analyzer::rust::native_points::RustDefinitionLookup {
        if self.reuse_disabled {
            return crate::analyzer::rust::native_points::resolve_rust_definition_bounded_with_evidence(query);
        }
        if self.operation.is_none() && self.borrowed_operation.is_none() {
            let cancellation = query.cancellation.cloned().unwrap_or_default();
            let opened = self.factory.open(&cancellation);
            match opened {
                Ok(
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(
                        operation,
                    ),
                ) => {
                    self.operation = Some(operation);
                },
                outcome => {
                    self.reuse_disabled = true;
                    return (crate::analyzer::rust::native_points::resolve_rust_definition_open_failure(
                        query, outcome,
                    ), CallEvidence::default(), Default::default());
                }
            }
        }
        let operation = retained_operation(&mut self.borrowed_operation, &mut self.operation)
            .expect("ready Rust batch operation is retained");
        assert!(
            operation.inventory().reader_is_autocommit(),
            "scalar entry must not retain a read transaction"
        );
        let result = self.factory.resolve_with_evidence(operation, query);
        assert!(
            operation.inventory().reader_is_autocommit(),
            "scalar exit must close its stage read transaction"
        );
        if has_native_store_fault(std::iter::once(&result)) {
            self.retire_operation();
        }
        result
    }
}

/// Whether any answer reports that the selected store was stale or failed.
fn has_native_store_fault<'r>(
    results: impl IntoIterator<Item = &'r crate::analyzer::rust::native_points::RustDefinitionLookup>,
) -> bool {
    results.into_iter().any(|(result, _, _)| {
        matches!(
            result,
            BoundedResolution::Complete { value, .. }
                if value.diagnostics.iter().any(|diagnostic| {
                    matches!(diagnostic.kind.as_str(), "native_stale" | "native_store_error")
                })
        )
    })
}

/// The slots the latest precompute on this thread populated, one per request.
#[cfg(test)]
pub(crate) fn precomputed_slots_for_test() -> Vec<bool> {
    PRECOMPUTED_SLOTS_FOR_TEST.with(|slots| slots.borrow().clone())
}

#[cfg(test)]
thread_local! {
    static PRECOMPUTED_SLOTS_FOR_TEST: std::cell::RefCell<Vec<bool>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn precompute_rust_call_target_batch<'analyzer: 'selection, 'selection>(
    analyzer: &dyn IAnalyzer,
    context: &mut DefinitionBatchContext<'_, '_>,
    requests: &[DefinitionLookupRequest],
    cancellation: Option<&CancellationToken>,
    batch: &mut RustDefinitionBatchOperation<'analyzer, '_, 'selection, '_>,
) {
    let Some(first) = requests.first() else {
        return;
    };
    // One shared source and operation serve the whole batch.
    if requests.iter().any(|request| request.file != first.file) {
        return;
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return;
    }
    let Ok(source) = context.source(&first.file) else {
        return;
    };
    let tree = context.tree(&first.file, Language::Rust, &source);
    let mut request_indices = Vec::with_capacity(requests.len());
    let mut sites = Vec::with_capacity(requests.len());
    for (index, request) in requests.iter().enumerate() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return;
        }
        if let Ok(site) =
            focused_reference_site(context, request, Language::Rust, &source, tree.as_ref())
        {
            request_indices.push(index);
            sites.push(site);
        }
    }
    if sites.len() < 2 {
        return;
    }
    let queries = request_indices
        .iter()
        .zip(&sites)
        .map(
            |(&index, site)| brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                analyzer,
                file: &requests[index].file,
                source: &source,
                tree: tree.as_ref(),
                site,
                budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                cancellation,
            },
        )
        .collect();
    let batch_cancellation = cancellation.cloned().unwrap_or_default();
    batch.precompute(
        queries,
        &request_indices,
        requests.len(),
        &batch_cancellation,
    );
}

/// Resolve native call targets on an already captured worker operation.
/// The returned vocabulary contains no semantic artifact or relation handles.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_call_target_batch_in_operation<'a: 'selection, 'selection>(
    analyzer: &'a dyn IAnalyzer,
    requests: Vec<DefinitionLookupRequest>,
    file: ProjectFile,
    source: Arc<str>,
    cancellation: &CancellationToken,
    factory: &crate::analyzer::rust::native_points::RustDefinitionOperationFactory<'a>,
    operation: &mut dyn RustSelectedOperation<'selection>,
) -> Vec<CallTargetLookupOutcome> {
    let _timing = profiling::scope("get_definition::resolve_call_target_batch");
    profiling::note_with(|| format!("request_count={}", requests.len()));
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    context.sources.insert(file, Ok(source));
    record_definition_batch_probe_reads(analyzer, &mut context, &requests);
    let batch = RustDefinitionBatchOperation {
        factory: RustBatchFactory::Borrowed(factory),
        operation: None,
        borrowed_operation: Some(operation),
        reuse_disabled: false,
        precomputed: Vec::new(),
    };
    resolve_call_target_requests(
        analyzer,
        scope.token(),
        &mut context,
        requests,
        Some(cancellation),
        Some(&mut { batch }),
    )
}

pub(crate) fn associated_navigation_targets(
    analyzer: &dyn IAnalyzer,
    candidate: CodeUnit,
    operation: NavigationOperation,
) -> Result<AssociatedNavigationTargets, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
    use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;
    if analyzer
        .active_query_cancellation()
        .is_some_and(|token| token.is_cancelled())
    {
        return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
    }
    let mut members = Vec::new();
    let mut incomplete_reason = None;
    if language_for_file(candidate.source()) == Language::Rust
        && candidate.is_class()
        && let Some(provider) = analyzer.member_family_provider()
    {
        let relation = match operation {
            NavigationOperation::Declaration => MethodFamilyRelation::Implements,
            NavigationOperation::Definition => MethodFamilyRelation::ImplementedBy,
        };
        let family = provider.member_family(&candidate, None);
        if analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        if !family.is_proven() {
            incomplete_reason = family.reason;
        }
        members.extend(
            family
                .edges
                .into_iter()
                .filter(|edge| edge.relation == relation)
                .map(|edge| edge.target),
        );
    }
    Ok(AssociatedNavigationTargets {
        targets: associated_targets_or_candidate(members, candidate),
        incomplete_reason,
        truncated: false,
        structure_unavailable: false,
        unproven_link_unit: false,
    })
}

pub(crate) fn associated_targets_or_candidate(
    mut members: Vec<CodeUnit>,
    candidate: CodeUnit,
) -> Vec<NavigationTarget> {
    if members.is_empty() {
        members.push(candidate);
    }
    members
        .into_iter()
        .map(|code_unit| NavigationTarget {
            code_unit,
            declaration_range: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Range;
    use brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15892: exact proof replaces stale unsupported diagnostics and retains other focuses"
    )]
    fn exact_external_proof_accepts_unicode_member_prefix_and_preserves_other_focuses() {
        for source in [
            "fn probe() { dep::café(); }",
            "fn probe() { dep::Type::<dep::Arg>::café(); }",
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let member = source.find("café").unwrap();
            let mut focuses = vec![
                (member, member + 3, true),
                (member, member + "café".len(), true),
                (member, member, false),
                (source.find("dep").unwrap(), member + 3, false),
            ];
            if let Some(argument) = source.find("Arg") {
                focuses.push((argument, argument + 3, false));
            }
            for (start, end, callable) in focuses {
                let site = ResolvedReferenceSite {
                    path: "lib.rs".into(),
                    text: source[start..end].into(),
                    range: Range {
                        start_byte: start,
                        end_byte: end,
                        start_line: 1,
                        end_line: 1,
                    },
                    focus_start_byte: start,
                    focus_end_byte: end,
                };
                let mut outcome = no_definition(
                    "unsupported_generated_surface_boundary",
                    "retain the native answer",
                );
                outcome.reference = Some(site.clone());
                let mut evidence = CallEvidence::default();
                apply_exact_rust_external_proof(
                    &mut outcome,
                    &mut evidence,
                    &site,
                    &tree,
                    MethodSite::Primary,
                    RustExactProof::new(
                        (
                            ExactExternalCallProof::rust_external_call("dep::café", 0),
                            ResolverOwnedExternalCalleeIdentity::new(Language::Rust, "dep", "café"),
                        ),
                        RustExternalBasis::ResolverExact,
                    ),
                    None,
                );
                assert!(evidence.exact_external_call.is_some());
                assert_eq!(outcome.diagnostics.len(), 1);
                assert_eq!(
                    outcome.diagnostics[0].kind,
                    if callable {
                        "rust_exact_external_callable"
                    } else {
                        "unsupported_generated_surface_boundary"
                    },
                    "{source}/{start}..{end}: {outcome:#?}"
                );
                assert_eq!(
                    outcome.reference.as_ref().unwrap().text,
                    if callable { "dep::café" } else { &site.text }
                );
            }
        }
    }
}

#[cfg(test)]
mod external_entitlement_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon("#15892: typed proof basis selects the external diagnostic kind")]
    fn funnel_kind() {
        use brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;
        for (basis, expected) in [
            (
                RustExternalBasis::ModelDeclared,
                "rust_model_backed_external_callable",
            ),
            (
                RustExternalBasis::ResolverExact,
                "rust_exact_external_callable",
            ),
        ] {
            let answer = rust_external_boundary(
                "proved".into(),
                &ResolverOwnedExternalCalleeIdentity::new(Language::Rust, "dep", "call"),
                basis,
                None,
            );
            assert_eq!(
                answer.status,
                DefinitionLookupStatus::UnresolvableImportBoundary
            );
            assert_eq!(answer.diagnostics[0].kind, expected);
            assert!(answer.diagnostics[0].claim.is_some());
            assert!(
                rust_closed_world_for_diagnostic_kind(expected)
                    .unwrap()
                    .admits(answer.status)
            );
        }
    }
}
