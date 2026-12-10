//! The analyzer-owned half of Rust's type hierarchy: the `TypeHierarchyProvider`
//! and `MemberFamilyProvider` capability impls and the fallible memo behind
//! them.
//!
//! The index itself and every predicate it is built from live in
//! [`brokk_bifrost_rust::hierarchy`] and [`brokk_bifrost_rust::graph_support`].

use brokk_bifrost_core::analyzer::capabilities::{Cancelled, HierarchyAnswer, HierarchyOpenReason};
use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability;

#[cfg(test)]
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyOutcome;
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
#[cfg(test)]
use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;

use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer;

use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_rust::graph_support::RustCargoRouteError;
use brokk_bifrost_rust::graph_support::{
    is_rust_enum_declaration, is_rust_struct_declaration, is_rust_trait_declaration,
    is_rust_trait_impl_member_declaration, is_rust_type_alias_declaration,
    is_rust_type_member_declaration,
};
use brokk_bifrost_rust::hierarchy::{
    RustMemberFamily, rust_direct_ancestors_answer, rust_direct_descendants,
};

use crate::analyzer::rust::RustAnalyzer;

fn hierarchy_capture_scope<'a>(
    analyzer: &'a RustAnalyzer,
    scoped_cancellation: Option<&CancellationToken>,
) -> (AnalyzerQueryScope<'a>, Option<CancellationToken>) {
    let enclosing = analyzer.active_query_cancellation();
    let effective = match (enclosing, scoped_cancellation) {
        (Some(enclosing), Some(scoped)) => Some(scoped.combined_with_observing_self(&enclosing)),
        (Some(enclosing), None) => Some(enclosing),
        (None, Some(scoped)) => Some(scoped.clone()),
        (None, None) => None,
    };
    let capture = match effective.as_ref() {
        Some(token) => {
            AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(analyzer, token)
        }
        None => AnalyzerQueryScope::capturing_read_incompleteness(analyzer),
    };
    (capture, effective)
}

impl TypeHierarchyProvider for RustAnalyzer {
    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        self.direct_ancestors_answer(code_unit, None)
            .unwrap_or_else(|_| {
                HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                ))
            })
    }

    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        self.direct_descendants_answer(code_unit, None)
            .unwrap_or_else(|_| {
                HierarchyAnswer::incomplete(HierarchyOpenReason::DescendantIndexUnavailable)
            })
    }

    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        if !self.declares(code_unit.source(), code_unit) {
            return false;
        }
        let supported: Result<bool, RustCargoRouteError> = (|| {
            Ok(is_rust_trait_declaration(self, code_unit)?
                || is_rust_struct_declaration(self, code_unit)?
                || is_rust_enum_declaration(self, code_unit)?
                || is_rust_type_alias_declaration(self, code_unit)?)
        })();
        match supported {
            Ok(value) => value,
            Err(error) => {
                self.record_hierarchy_error(error);
                false
            }
        }
    }

    fn get_direct_ancestors_within(
        &self,
        code_unit: &CodeUnit,
        scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.direct_ancestors_answer(code_unit, Some(scope.cancellation()))
    }

    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.direct_descendants_answer(code_unit, Some(scope.cancellation()))
    }
}
#[cfg(test)]
thread_local! {
    static OWNER_SELECTION_FILLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static OWNER_SELECTION_EPOCH_FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

struct OwnerSelectionMemoEntry {
    answer: brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}
impl brokk_bifrost_core::domain_memo::ReplayEntry for OwnerSelectionMemoEntry {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for OwnerSelectionMemoEntry {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.receipt.retained_bytes()
    }
}
type OwnerSelectionMemo = brokk_bifrost_core::domain_memo::ReplayingRegion<
    (
        brokk_bifrost_analysis::analyzer::inventory::SelectedReadMemoIdentity,
        CodeUnit,
    ),
    OwnerSelectionMemoEntry,
>;

impl RustAnalyzer {
    fn memoized_member_owner_selections(
        &self,
        member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberFamilyAnswer, MemberOwnerInventoryReason as R, MemberOwnerInventoryStatus,
            MemberOwnerRows, MemberOwnerSelections,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause as U;
        let stopped = |reason| {
            MemberOwnerSelections::new(
                MemberFamilyAnswer::unsupported_answer().descendants,
                MemberOwnerInventoryStatus::Open(vec![reason]),
                MemberOwnerRows::empty(),
                &self._retention_budget,
            )
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return stopped(R::Cancelled);
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust") else {
            return stopped(R::ReaderUnavailable(U::ValidationFailed));
        };
        let question =
            rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot.clone());
        let result = read_frame::with_read_frame(
            &question,
            || Err(U::MissingOperationReadFrame),
            |inventory| {
                let _lease = inventory
                    .derivation_read_boxed()
                    .map_err(|error| self.store_failure(error))?;
                let read_identity = || {
                    inventory
                        .selected_read_memo_identity()
                        .map_err(|error| self.store_failure(error))
                };
                const MAX_SELECTION_ATTEMPTS: usize = 3;
                let Some(first_identity) = read_identity()? else {
                    return Err(U::ValidationFailed);
                };
                for _ in 0..MAX_SELECTION_ATTEMPTS {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return Err(U::Cancelled);
                    }
                    let Some(identity) = read_identity()? else {
                        return Err(U::ValidationFailed);
                    };
                    if !first_identity.same_reader_snapshot(identity) {
                        return Err(U::ValidationFailed);
                    }
                    let key = (identity, member.clone());
                    let memo = self.inner.active_query_request_memo::<OwnerSelectionMemo>();
                    if let Some(entry) = memo.as_ref().and_then(|memo| memo.peek(&key)) {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return Err(U::Cancelled);
                        }
                        if read_identity()? != Some(identity) {
                            return Err(U::ValidationFailed);
                        }
                        entry.receipt.replay();
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return Err(U::Cancelled);
                        }
                        if read_identity()? != Some(identity) {
                            return Err(U::ValidationFailed);
                        }
                        return Ok(entry.answer.clone());
                    }
                    let (answer, receipt) =
                        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                            self,
                            || self.compute_member_owner_selections(member, cancellation),
                        );
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return Err(U::Cancelled);
                    }
                    #[cfg(test)]
                    OWNER_SELECTION_EPOCH_FAULT.with(|fault| match fault.replace(0) {
                        1 => inventory.note_stage_content_commit(),
                        2 => {
                            inventory
                                .pause_stage_read()
                                .expect("pause selected test reader");
                            inventory
                                .resume_stage_read()
                                .expect("resume selected test reader");
                        }
                        _ => {}
                    });
                    let Some(after_fill) = read_identity()? else {
                        return Err(U::ValidationFailed);
                    };
                    if !first_identity.same_reader_snapshot(after_fill) {
                        return Err(U::ValidationFailed);
                    }
                    if after_fill != identity {
                        continue;
                    }
                    use brokk_bifrost_core::analyzer::reuse_verdict::{
                        CapBinding, CarriesReuseVerdict, ReuseVerdict, SelectionEvidence, admit,
                    };
                    let admitted = admit(
                        CapBinding::Unbound,
                        (),
                        receipt.reuse_verdict(),
                        ReuseVerdict::Content,
                        SelectionEvidence::NotApplicable,
                    )
                    .is_some();
                    if admitted
                        && receipt.request_memo_admissible()
                        && !answer.inventory_has_operational_failure()
                        && let Some(memo) = memo
                    {
                        let entry =
                            memo.insert(key.clone(), OwnerSelectionMemoEntry { answer, receipt });
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            memo.invalidate(&key);
                            return Err(U::Cancelled);
                        }
                        if read_identity()? != Some(identity) {
                            memo.invalidate(&key);
                            return Err(U::ValidationFailed);
                        }
                        return Ok(entry.answer.clone());
                    }
                    return Ok(answer);
                }
                Err(U::ValidationFailed)
            },
        );
        match result.and_then(|answer| answer) {
            Ok(answer) => answer,
            Err(U::Cancelled) => stopped(R::Cancelled),
            Err(cause) => stopped(R::ReaderUnavailable(cause)),
        }
    }

    fn compute_member_owner_selections(
        &self,
        member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerIdentity, MemberOwnerInventoryReason, MemberOwnerInventoryStatus,
            MemberOwnerRows, MemberOwnerSelection, MemberOwnerSelectionReason,
            MemberOwnerSelections, MemberOwnerUnknownReason, ResolvedMemberSelf,
        };
        use brokk_bifrost_rust::hierarchy::{
            RustMemberOwnerSelection, RustOwnerSelectionReason, rust_member_owner_selections,
        };

        if rust_member_family_capability(member) == MemberFamilyCapability::Unsupported {
            return MemberOwnerSelections::unsupported();
        }
        #[cfg(test)]
        OWNER_SELECTION_FILLS.with(|fills| fills.set(fills.get() + 1));
        let (scope, cancellation) = hierarchy_capture_scope(self, cancellation);
        let family_completeness = self
            .member_family(member, cancellation.as_ref())
            .descendants;
        let selected = match rust_member_owner_selections(
            self,
            scope.token(),
            member,
            &|| {
                !cancellation
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
            },
            &self._retention_budget,
        ) {
            Ok(selected) => selected,
            Err(RustCargoRouteError::Cancelled) => {
                return MemberOwnerSelections::new(
                    family_completeness,
                    MemberOwnerInventoryStatus::Open(vec![MemberOwnerInventoryReason::Cancelled]),
                    MemberOwnerRows::empty(),
                    &self._retention_budget,
                );
            }
            Err(error) => {
                self.record_hierarchy_error(error);
                return MemberOwnerSelections::new(
                    family_completeness,
                    MemberOwnerInventoryStatus::Open(vec![
                        MemberOwnerInventoryReason::FactsUnavailable,
                    ]),
                    MemberOwnerRows::empty(),
                    &self._retention_budget,
                );
            }
        };
        let Some(RustMemberOwnerSelection {
            trait_declaration,
            owners,
            complete,
            owners_charge: owner_charge,
        }) = selected
        else {
            return MemberOwnerSelections::new(
                family_completeness,
                MemberOwnerInventoryStatus::Open(vec![
                    MemberOwnerInventoryReason::ContractUnavailable,
                ]),
                MemberOwnerRows::empty(),
                &self._retention_budget,
            );
        };
        let projection_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &self._retention_budget,
                owners.len() * std::mem::size_of::<MemberOwnerSelection>(),
            );
        let owners = owners
            .into_iter()
            .take_while(|_| {
                !cancellation
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
            })
            .map(|owner| {
                let resolved_self = owner.resolved_self.map(|declaration| ResolvedMemberSelf {
                    declaration,
                    substitution: Vec::new(),
                });
                let reason = match owner.reason {
                    RustOwnerSelectionReason::OwnItem => MemberOwnerSelectionReason::OwnItem,
                    RustOwnerSelectionReason::Default => MemberOwnerSelectionReason::Default,
                    reason => MemberOwnerSelectionReason::Unknown(match reason {
                        RustOwnerSelectionReason::ContractUnavailable => {
                            MemberOwnerUnknownReason::ContractUnavailable
                        }
                        RustOwnerSelectionReason::BodyUnavailable => {
                            MemberOwnerUnknownReason::BodyUnavailable
                        }
                        RustOwnerSelectionReason::DeclarationLinks => {
                            MemberOwnerUnknownReason::DeclarationLinks
                        }
                        RustOwnerSelectionReason::GeneratedSurface => {
                            MemberOwnerUnknownReason::GeneratedSurface
                        }
                        RustOwnerSelectionReason::ConditionalSurface => {
                            MemberOwnerUnknownReason::ConditionalSurface
                        }
                        RustOwnerSelectionReason::UnresolvedSelf => {
                            MemberOwnerUnknownReason::UnresolvedSelf
                        }
                        RustOwnerSelectionReason::GenericOwner => {
                            MemberOwnerUnknownReason::GenericOwner
                        }
                        RustOwnerSelectionReason::NoDefaultBody => {
                            MemberOwnerUnknownReason::NoDefaultBody
                        }
                        RustOwnerSelectionReason::OwnItem | RustOwnerSelectionReason::Default => {
                            unreachable!()
                        }
                    }),
                };
                MemberOwnerSelection {
                    owner: MemberOwnerIdentity {
                        file: owner.file,
                        declaration: owner.declaration,
                    },
                    resolved_self,
                    selected_method: owner.selected_method,
                    reason,
                }
            })
            .collect();
        let mut reasons =
            vec![MemberOwnerInventoryReason::ImplementorReadinessUnavailable { trait_declaration }];
        if !complete
            || scope.store_error().is_some()
            || !scope.captured_read_incompleteness().is_empty()
        {
            reasons.push(MemberOwnerInventoryReason::FactsUnavailable);
        }
        drop(owner_charge);
        drop(projection_charge);
        MemberOwnerSelections::new(
            family_completeness,
            MemberOwnerInventoryStatus::Open(reasons),
            MemberOwnerRows::new(owners, &self._retention_budget),
            &self._retention_budget,
        )
    }
}

/// Rust's member family: which method of a trait impl answers each method a
/// trait declares (#1721).
///
/// Rust writes the relation down. `impl Trait for Type` names both ends, and
/// [`RustHierarchyIndex::build`] already resolves both through the file's
/// import binders to exact `CodeUnit`s -- the same pass that produces the type
/// relation. The member family is that proof read one level down: inside a
/// resolved trait-impl edge, an impl member is paired with the trait method of
/// the same name and the same declared parameter count. Nothing is matched by
/// fully-qualified name or by rendered signature text, and no pair exists
/// outside a resolved trait-impl edge, so an inherent method that shares a
/// name with a trait method is not a member of the family and neither is a
/// different trait's same-named method.
///
/// `proven` means "exhaustive over the indexed workspace": every Rust file
/// read and parsed, the pair cap unfired, and the trait at the far end has no
/// implementation this pass could not attribute. A blanket impl
/// (`impl<T: Bound> Trait for T`), an impl for a type the resolver cannot
/// name, an impl whose trait reference does not resolve, a macro that can
/// contribute members to the trait or its impls -- each one makes that trait's
/// family `incomplete`. Established edges remain available, while dispatch
/// must preserve the unknown remainder.
///
/// One boundary is stated rather than detected. A trait impl produced by
/// expanding a macro whose token tree does not itself contain the `impl` item
/// is in no index Bifrost builds -- not the declaration index, not the type
/// relation -- so no member family can see it. "Exhaustive over the indexed
/// workspace" is exactly that scope, the same scope Go's family states.
impl MemberFamilyProvider for RustAnalyzer {
    fn with_member_owner_selection_batch(
        &self,
        _member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
        callback: &mut dyn FnMut(),
    ) {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity, selected_rust_snapshot,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome as Inputs;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedMountInventoryOpenOutcome as Open, SelectedResolutionLanguage,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause as U;
        let (_scope, batch_token) = hierarchy_capture_scope(self, cancellation);
        let batch_token = batch_token.unwrap_or_default();
        // Existing operation frames retain authority. A mismatched one refuses
        // inside with_read_frame instead of being hidden by a new inventory.
        if brokk_bifrost_analysis::analyzer::store::resolution_operation::retained_rust_operation_frame_active()
            || brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_selected_operation_active()
        {
            callback();
            return;
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("rust").cloned() else {
            callback();
            return;
        };
        let identity =
            rust_route_question_identity(self, self.analyzer_store().as_ref(), snapshot.clone());
        read_frame::with_query_read_frame(
            identity,
            || {
                let inputs = self
                    .inner
                    .selected_rust_resolution_overlay_inputs_for_frame(
                        snapshots.as_ref(),
                        &batch_token,
                        None,
                    )
                    .map_err(|error| self.store_failure(error))?;
                let (masks, content_mounts) = match inputs {
                    Inputs::Ready {
                        masks,
                        content_mounts,
                    } => (masks, content_mounts),
                    Inputs::Cancelled => return Err(U::Cancelled),
                    Inputs::Unavailable(reason) => {
                        return Err(U::Failed(
                            format!("Rust owner selection unavailable: {reason:?}").into(),
                        ));
                    }
                    Inputs::Stale(reason) => {
                        return Err(U::Failed(
                            format!("Rust owner selection stale: {reason:?}").into(),
                        ));
                    }
                };
                let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
                match self
                    .analyzer_store()
                    .open_selected_mount_inventory_with_content_mounts(
                        self.inner.workspace_id(),
                        snapshots.as_ref(),
                        &languages,
                        &masks,
                        &content_mounts,
                        &batch_token,
                    )
                    .map_err(|error| self.store_failure(error))?
                {
                    Open::Ready(inventory) => {
                        if selected_rust_snapshot(&*inventory).ok().as_ref() != Some(&snapshot) {
                            return Err(U::ValidationFailed);
                        }
                        inventory.stamp_declared_rust_route_recipe();
                        Ok(inventory)
                    }
                    Open::Cancelled => Err(U::Cancelled),
                    Open::Unavailable(reason) => Err(U::Failed(
                        format!("Rust owner inventory unavailable: {reason:?}").into(),
                    )),
                    Open::Stale(reason) => Err(U::Failed(
                        format!("Rust owner inventory stale: {reason:?}").into(),
                    )),
                }
            },
            callback,
        );
    }

    fn member_owner_selections(
        &self,
        member: &CodeUnit,
        _receiver: brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape,
        concrete_self: Option<
            &brokk_bifrost_analysis::analyzer::usages::member_family::ResolvedMemberSelf,
        >,
        _call_site: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections {
        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerRows;
        if rust_member_family_capability(member) == MemberFamilyCapability::Unsupported {
            return brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections::unsupported();
        }
        let (scope, token) = hierarchy_capture_scope(self, None);
        let mut answer = brokk_bifrost_analysis::analyzer::usages::member_family::with_member_owner_selection_batch(self, member, token.as_ref(), || {
            self.memoized_member_owner_selections(member, token.as_ref())
        });
        if let Some(exact) = concrete_self {
            answer.owners = answer.owners.filtered(&self._retention_budget, |owner| {
                !token.as_ref().is_some_and(CancellationToken::is_cancelled)
                    && owner
                        .resolved_self
                        .as_ref()
                        .is_none_or(|resolved| resolved == exact)
            });
        }
        if token.as_ref().is_some_and(CancellationToken::is_cancelled) {
            answer = brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections::new(
                answer.family_completeness,
                brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerInventoryStatus::Open(vec![brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerInventoryReason::Cancelled]),
                MemberOwnerRows::empty(), &self._retention_budget,
            );
        }
        drop(scope);
        answer
    }

    fn member_family_capability(&self, member: &CodeUnit) -> MemberFamilyCapability {
        rust_member_family_capability(member)
    }

    fn member_family(
        &self,
        member: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> MemberFamilyAnswer {
        rust_member_family(self, member, cancellation)
    }
}

/// What a Rust declaration's own recorded structure can discriminate.
///
/// `NameAndArity` is the measured level. Rust forbids overloading, so a trait
/// declares at most one method of a given name and an impl block of that trait
/// declares at most one member answering it; the parameter count read from the
/// declaration's `parameters` node is the structural check that the pair the
/// resolved trait-impl edge singles out is the pair the compiler would make.
/// Parameter type spellings are deliberately not compared: an impl legitimately
/// writes a concrete type where the trait writes `Self::Item` or a type
/// parameter, so comparing spellings would reject correct implementations.
pub fn rust_member_family_capability(member: &CodeUnit) -> MemberFamilyCapability {
    if language_for_file(member.source()) != Language::Rust {
        return MemberFamilyCapability::Unsupported;
    }
    MemberFamilyCapability::NameAndArity
}

/// One Rust member's family, read out of the workspace trait-impl index.
fn rust_member_family(
    analyzer: &RustAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    let capability = rust_member_family_capability(member);
    if capability == MemberFamilyCapability::Unsupported {
        return MemberFamilyAnswer::unsupported_answer();
    }
    let (scope, effective) = hierarchy_capture_scope(analyzer, cancellation);
    let cancelled = || {
        effective
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    if cancelled() {
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }
    if !member.is_function() {
        let is_type_member = is_rust_type_member_declaration(analyzer, member);
        if cancelled() {
            return MemberFamilyAnswer::incomplete(
                capability,
                MemberFamilyReason::HierarchyTruncated,
            );
        }
        match is_type_member {
            Ok(true) => {}
            Ok(false) => {
                return MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod);
            }
            Err(error) => {
                analyzer.record_hierarchy_error(error);
                return MemberFamilyAnswer::incomplete(
                    capability,
                    MemberFamilyReason::HierarchyTruncated,
                );
            }
        }
    }

    let family = match brokk_bifrost_rust::hierarchy::rust_member_family_and_setup_of_while(
        analyzer,
        scope.token(),
        member,
        &|| !cancelled(),
    ) {
        Ok(answer) => answer,
        Err(RustCargoRouteError::Cancelled) => {
            return MemberFamilyAnswer::incomplete(
                capability,
                MemberFamilyReason::HierarchyTruncated,
            );
        }
        Err(error) => {
            if !cancelled() {
                analyzer.record_hierarchy_error(error);
            }
            return MemberFamilyAnswer::incomplete(
                capability,
                MemberFamilyReason::HierarchyTruncated,
            );
        }
    };
    let (family, setup_unavailable) = family;
    if cancelled() {
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }
    // An unavailable census setup read opened the census rather than failing
    // the question; it is still the operational stop it was before (#17938).
    if setup_unavailable {
        analyzer.record_hierarchy_error(RustCargoRouteError::Unavailable);
    }
    let (implements, implemented_by, reason) = match family {
        RustMemberFamily::Proven {
            implements,
            implemented_by,
        } => (implements, implemented_by, None),
        RustMemberFamily::NotEnumerable {
            implements,
            implemented_by,
            reason,
        } => (implements, implemented_by, Some(reason)),
        // A free function and an inherent method join no trait family, and
        // that is a complete answer: Rust dispatches an inherent method
        // statically. A member the index did not record while its declaration
        // site *is* a trait or a trait impl is a fact the index is missing,
        // not an exclusion.
        RustMemberFamily::NotTracked => {
            if !scope.captured_read_incompleteness().is_empty() {
                return MemberFamilyAnswer::incomplete(
                    capability,
                    MemberFamilyReason::HierarchyTruncated,
                );
            }
            let associated: Result<bool, RustCargoRouteError> = (|| {
                if let Some(parent) = analyzer.parent_of(member)
                    && brokk_bifrost_rust::graph_support::is_trait_owner(analyzer, &parent)?
                {
                    return Ok(true);
                }
                is_rust_trait_impl_member_declaration(analyzer, member)
            })();
            if cancelled() {
                return MemberFamilyAnswer::incomplete(
                    capability,
                    MemberFamilyReason::HierarchyTruncated,
                );
            }
            return match associated {
                Ok(true) => {
                    MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::OwnerUnknown)
                }
                Ok(false) => {
                    MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod)
                }
                Err(error) => {
                    analyzer.record_hierarchy_error(error);
                    MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::OwnerUnknown)
                }
            };
        }
    };

    // Rust has no overloading, so the trait method a member answers is singled
    // out by its name inside the resolved trait-impl edge, with the declared
    // parameter count as the structural confirmation.
    let answer =
        brokk_bifrost_analysis::analyzer::usages::member_family::proven_member_family_answer(
            capability,
            member,
            implements.into_iter().map(|edge| (edge.member, edge.owner)),
            implemented_by
                .into_iter()
                .map(|edge| (edge.member, edge.owner)),
        );
    if let Some(reason) = reason.or_else(|| {
        (!scope.captured_read_incompleteness().is_empty())
            .then_some(MemberFamilyReason::HierarchyTruncated)
    }) {
        MemberFamilyAnswer::incomplete_with_edges(capability, reason, answer.edges, Vec::new())
    } else {
        answer
    }
}

impl RustAnalyzer {
    fn direct_ancestors_answer(
        &self,
        code_unit: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let (capture, effective) = hierarchy_capture_scope(self, cancellation);
        let cancelled = || {
            effective
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        };
        let cancelled_answer = || {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                Err(Cancelled)
            } else {
                Ok(HierarchyAnswer::incomplete(
                    HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated),
                ))
            }
        };
        if cancelled() {
            return cancelled_answer();
        }
        let result = self.direct_ancestors_routed(code_unit, &|| !cancelled());
        if cancelled() {
            return cancelled_answer();
        }
        let mut answer = match result {
            Ok(answer) => self.project_direct_ancestors(answer),
            Err(RustCargoRouteError::Cancelled) => return cancelled_answer(),
            Err(error) => {
                self.record_hierarchy_error(error);
                HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                ))
            }
        };
        if !capture.captured_read_incompleteness().is_empty() && answer.open.is_empty() {
            answer.open.push(HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyTruncated,
            ));
        }
        Ok(answer)
    }

    fn direct_descendants_answer(
        &self,
        code_unit: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let (capture, effective) = hierarchy_capture_scope(self, cancellation);
        let cancelled = || {
            effective
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        };
        let cancelled_answer = || {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                Err(Cancelled)
            } else {
                Ok(HierarchyAnswer::incomplete(
                    HierarchyOpenReason::DescendantIndexUnavailable,
                ))
            }
        };
        if cancelled() {
            return cancelled_answer();
        }
        let descendants = (|| {
            if !self.descendant_eligible(code_unit)? {
                return Ok(HashSet::default());
            }
            rust_direct_descendants(self, capture.token(), code_unit, &|| !cancelled())
        })();
        if cancelled() {
            return cancelled_answer();
        }
        match descendants {
            Ok(descendants) => {
                let mut edges: Vec<_> = descendants.into_iter().collect();
                edges.sort();
                let mut answer = HierarchyAnswer::complete(edges);
                if !capture.captured_read_incompleteness().is_empty() {
                    answer
                        .open
                        .push(HierarchyOpenReason::DescendantIndexUnavailable);
                }
                Ok(answer)
            }
            Err(RustCargoRouteError::Cancelled) => cancelled_answer(),
            Err(error) => {
                self.record_hierarchy_error(error);
                Ok(HierarchyAnswer::incomplete(
                    HierarchyOpenReason::DescendantIndexUnavailable,
                ))
            }
        }
    }

    fn descendant_eligible(&self, code_unit: &CodeUnit) -> Result<bool, RustCargoRouteError> {
        if !self.declares(code_unit.source(), code_unit) {
            return Ok(false);
        }
        is_rust_trait_declaration(self, code_unit)
    }

    pub(crate) fn direct_ancestors(
        &self,
        code_unit: &CodeUnit,
    ) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
        let answer = self.direct_ancestors_routed(code_unit, &|| true)?;
        if answer.complete {
            Ok(answer.value)
        } else {
            Err(RustCargoRouteError::Unavailable)
        }
    }

    fn direct_ancestors_routed(
        &self,
        code_unit: &CodeUnit,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>,
        RustCargoRouteError,
    > {
        if !self.declares(code_unit.source(), code_unit) {
            return Ok(brokk_bifrost_rust::graph_support::RustRoutedAnswer::complete(Vec::new()));
        }
        let is_trait = is_rust_trait_declaration(self, code_unit)?;
        if is_trait
            || !(is_rust_struct_declaration(self, code_unit)?
                || is_rust_enum_declaration(self, code_unit)?
                || is_rust_type_alias_declaration(self, code_unit)?)
        {
            return Ok(brokk_bifrost_rust::graph_support::RustRoutedAnswer::complete(Vec::new()));
        }
        let scope = AnalyzerQueryScope::new(self);
        rust_direct_ancestors_answer(self, scope.token(), code_unit, keep_going)
    }

    fn project_direct_ancestors(
        &self,
        answer: brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>,
    ) -> HierarchyAnswer {
        if answer.complete {
            HierarchyAnswer::complete(answer.value)
        } else {
            self.record_hierarchy_error(RustCargoRouteError::Unavailable);
            HierarchyAnswer {
                open: vec![HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                )],
                ..HierarchyAnswer::complete(answer.value)
            }
        }
    }

    /// Report route incompleteness at the query boundary. Store failures are
    /// recorded at their source, before they become route unavailability.
    pub(crate) fn record_hierarchy_error(&self, error: RustCargoRouteError) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;

        self.record_query_incomplete(match error {
            RustCargoRouteError::Unavailable => QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustHierarchyEvidenceUnavailable),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            RustCargoRouteError::Cancelled => QueryReadIncomplete::Cancelled,
        });
    }
}
#[cfg(test)]
fn hierarchy_has_trait_implementation_relation(
    hierarchy: &brokk_bifrost_rust::hierarchy::RustHierarchyIndex,
    from: &str,
    to: &str,
) -> bool {
    hierarchy.relations.iter().any(|relation| {
        relation.from.fq_name() == from
            && relation.to.fq_name() == to
            && relation.kind
                == brokk_bifrost_core::analyzer::type_relations::TypeRelationKind::TraitImplementation
    })
}

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::hierarchy::*;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    #[test]
    fn member_owner_selections_read_exact_impl_tables() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus, MemberOwnerSelectionReason,
            MemberOwnerUnknownReason, ResolvedMemberSelf,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;

        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                include_str!("../../../tests/fixtures/member-owner-selections/Cargo.toml"),
            ),
            (
                "src/lib.rs",
                include_str!("../../../tests/fixtures/member-owner-selections/src/lib.rs"),
            ),
            (
                "src/overrides.rs",
                include_str!("../../../tests/fixtures/member-owner-selections/src/overrides.rs"),
            ),
        ]);
        let draw = definition(&analyzer, "member_owner_selections.Draw.draw");
        let site = SourceLocationRequest {
            file: draw.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let (answer, cold_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                analyzer.member_owner_selections(&draw, CalleeTypeShape::DynTrait, None, &site)
            });
        let (_, warm_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                analyzer.member_owner_selections(&draw, CalleeTypeShape::DynTrait, None, &site)
            });
        let file_reads = |ledger: &brokk_bifrost_analysis::analyzer::ReadLedger| {
            ledger
                .keys()
                .into_iter()
                .filter(|key| matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::File { .. }))
                .collect::<std::collections::HashSet<_>>()
        };
        assert!(!file_reads(&cold_reads).is_empty());
        assert_eq!(file_reads(&cold_reads), file_reads(&warm_reads));
        assert!(
            matches!(&answer.inventory, MemberOwnerInventoryStatus::Open(reasons)
            if matches!(reasons.as_slice(), [MemberOwnerInventoryReason::ImplementorReadinessUnavailable { .. }]))
        );
        assert_eq!(
            answer.family_completeness.outcome,
            analyzer.member_family(&draw, None).descendants.outcome
        );
        assert_eq!(answer.owners.len(), 10, "{answer:?}");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let stopped = brokk_bifrost_analysis::analyzer::usages::member_family::with_member_owner_selection_batch(
            &analyzer, &draw, Some(&cancelled), || analyzer.member_owner_selections(&draw, CalleeTypeShape::DynTrait, None, &site)
        );
        assert!(stopped.owners.is_empty());
        assert!(
            matches!(stopped.inventory, MemberOwnerInventoryStatus::Open(reasons)
            if reasons.contains(&MemberOwnerInventoryReason::Cancelled))
        );
        for name in [
            "A",
            "B",
            "Inherits",
            "Empty",
            "Macro",
            "Conditional",
            "Transformed",
            "MyUnion",
        ] {
            let identity = definition(&analyzer, &format!("member_owner_selections.{name}"));
            let owner = answer
                .owners
                .iter()
                .find(|owner| {
                    owner
                        .resolved_self
                        .as_ref()
                        .is_some_and(|resolved| resolved.declaration == identity)
                })
                .unwrap_or_else(|| panic!("missing {name}: {answer:?}"));
            match name {
                "A" | "B" => {
                    assert_eq!(
                        owner.reason,
                        MemberOwnerSelectionReason::OwnItem,
                        "{owner:?}"
                    );
                    assert_ne!(owner.selected_method.as_ref(), Some(&draw));
                }
                "Inherits" | "Empty" | "MyUnion" => {
                    assert_eq!(
                        owner.reason,
                        MemberOwnerSelectionReason::Default,
                        "{owner:?}"
                    );
                    assert_eq!(owner.selected_method.as_ref(), Some(&draw));
                }
                "Macro" | "Conditional" | "Transformed" => {
                    let expected = if name != "Conditional" {
                        MemberOwnerUnknownReason::GeneratedSurface
                    } else {
                        MemberOwnerUnknownReason::ConditionalSurface
                    };
                    assert_eq!(
                        owner.reason,
                        MemberOwnerSelectionReason::Unknown(expected),
                        "{owner:?}"
                    );
                    assert!(owner.selected_method.is_none());
                }
                _ => unreachable!(),
            }
        }
        assert!(answer.owners.iter().any(|owner| owner.reason
            == MemberOwnerSelectionReason::Unknown(MemberOwnerUnknownReason::GenericOwner)));
        assert!(answer.owners.iter().any(|owner| owner.reason
            == MemberOwnerSelectionReason::Unknown(MemberOwnerUnknownReason::UnresolvedSelf)));
        let tick = definition(&analyzer, "member_owner_selections.Draw.tick");
        let tick_answer = analyzer.member_owner_selections(
            &tick,
            CalleeTypeShape::TraitBoundGeneric,
            None,
            &site,
        );
        let empty = definition(&analyzer, "member_owner_selections.Empty");
        let empty_owner = tick_answer
            .owners
            .iter()
            .find(|owner| {
                owner
                    .resolved_self
                    .as_ref()
                    .is_some_and(|resolved| resolved.declaration == empty)
            })
            .unwrap();
        assert_eq!(empty_owner.reason, MemberOwnerSelectionReason::Default);
        assert_eq!(empty_owner.selected_method.as_ref(), Some(&tick));
        let exact = ResolvedMemberSelf {
            declaration: definition(&analyzer, "member_owner_selections.A"),
            substitution: Vec::new(),
        };
        let filtered =
            analyzer.member_owner_selections(&draw, CalleeTypeShape::Nominal, Some(&exact), &site);
        assert_eq!(filtered.owners.len(), 3, "{filtered:?}");
        let exact_owner = filtered
            .owners
            .iter()
            .find(|owner| owner.resolved_self.as_ref() == Some(&exact))
            .expect("the exact A owner is retained");
        assert_eq!(exact_owner.reason, MemberOwnerSelectionReason::OwnItem);
        let different = definition(&analyzer, "member_owner_selections.B");
        assert!(
            !filtered.owners.iter().any(|owner| owner
                .resolved_self
                .as_ref()
                .is_some_and(|resolved| resolved.declaration == different)),
            "{filtered:?}"
        );
        for reason in [
            MemberOwnerUnknownReason::GenericOwner,
            MemberOwnerUnknownReason::UnresolvedSelf,
        ] {
            let unknown = filtered
                .owners
                .iter()
                .find(|owner| owner.reason == MemberOwnerSelectionReason::Unknown(reason))
                .unwrap_or_else(|| panic!("missing {reason:?}: {filtered:?}"));
            let original = answer
                .owners
                .iter()
                .find(|owner| owner.reason == unknown.reason)
                .expect("the concrete query retains an existing unknown owner");
            assert_eq!(unknown.owner, original.owner);
            assert!(unknown.resolved_self.is_none());
            assert!(unknown.selected_method.is_none());
        }
        let union_self = ResolvedMemberSelf {
            declaration: definition(&analyzer, "member_owner_selections.MyUnion"),
            substitution: Vec::new(),
        };
        let union_answer = analyzer.member_owner_selections(
            &draw,
            CalleeTypeShape::Nominal,
            Some(&union_self),
            &site,
        );
        assert_eq!(union_answer.owners.len(), 3, "{union_answer:?}");
        let union_owner = union_answer
            .owners
            .iter()
            .find(|owner| owner.resolved_self.as_ref() == Some(&union_self))
            .expect("the exact union owner is retained");
        assert_eq!(union_owner.reason, MemberOwnerSelectionReason::Default);
        assert_eq!(union_owner.selected_method.as_ref(), Some(&draw));
        let impl_method = exact_owner
            .selected_method
            .as_ref()
            .expect("A owns its override");
        assert_ne!(impl_method.source(), draw.source());
        let through_impl =
            analyzer.member_owner_selections(impl_method, CalleeTypeShape::DynTrait, None, &site);
        assert_eq!(through_impl.inventory, answer.inventory);
        assert_eq!(
            through_impl.owners.len(),
            answer.owners.len(),
            "{through_impl:?}"
        );
        for (actual, expected) in through_impl.owners.iter().zip(&answer.owners) {
            assert_eq!(
                (
                    &actual.owner,
                    &actual.resolved_self,
                    &actual.selected_method,
                    actual.reason
                ),
                (
                    &expected.owner,
                    &expected.resolved_self,
                    &expected.selected_method,
                    expected.reason
                )
            );
        }
        let alias_target = ResolvedMemberSelf {
            declaration: definition(&analyzer, "member_owner_selections.Foo"),
            substitution: Vec::new(),
        };
        let alias_filtered = analyzer.member_owner_selections(
            &draw,
            CalleeTypeShape::Nominal,
            Some(&alias_target),
            &site,
        );
        assert_eq!(alias_filtered.owners.len(), 2, "{alias_filtered:?}");
        assert!(
            alias_filtered
                .owners
                .iter()
                .all(|owner| owner.resolved_self.is_none()
                    && owner.selected_method.is_none()
                    && matches!(owner.reason, MemberOwnerSelectionReason::Unknown(_))),
            "{alias_filtered:?}"
        );
        let wrapped = definition(
            &analyzer,
            "member_owner_selections.transformed_contract.Wrapped.run",
        );
        let wrapped_answer =
            analyzer.member_owner_selections(&wrapped, CalleeTypeShape::DynTrait, None, &site);
        assert_eq!(wrapped_answer.owners.len(), 1, "{wrapped_answer:?}");
        assert_eq!(
            wrapped_answer.owners[0].reason,
            MemberOwnerSelectionReason::Unknown(MemberOwnerUnknownReason::GeneratedSurface)
        );
        let required = definition(&analyzer, "member_owner_selections.Required.required");
        let required_answer =
            analyzer.member_owner_selections(&required, CalleeTypeShape::DynTrait, None, &site);
        assert_eq!(required_answer.owners.len(), 2, "{required_answer:?}");
        assert!(
            required_answer
                .owners
                .iter()
                .any(|owner| owner.reason == MemberOwnerSelectionReason::OwnItem)
        );
        assert!(required_answer.owners.iter().any(|owner| owner.reason
            == MemberOwnerSelectionReason::Unknown(MemberOwnerUnknownReason::NoDefaultBody)));

        let namespaced_method = analyzer
            .get_definitions("member_owner_selections.Namespaced.Item")
            .into_iter()
            .find(|unit| unit.is_function())
            .expect("the value-namespace Item method is distinct from its associated type");
        let namespaced_answer = analyzer.member_owner_selections(
            &namespaced_method,
            CalleeTypeShape::DynTrait,
            None,
            &site,
        );
        assert_eq!(namespaced_answer.owners.len(), 1, "{namespaced_answer:?}");
        assert_eq!(
            namespaced_answer.owners[0].reason,
            MemberOwnerSelectionReason::Default
        );
        assert_eq!(
            namespaced_answer.owners[0].selected_method.as_ref(),
            Some(&namespaced_method)
        );

        // The workspace provider must reach the same real Rust source reader.
        let workspace = brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer::new(
            std::collections::BTreeMap::from([(
                Language::Rust,
                brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(analyzer),
            )]),
        );
        let delegated =
            workspace.member_owner_selections(&draw, CalleeTypeShape::ImplTrait, None, &site);
        assert_eq!(delegated.owners.len(), answer.owners.len());
        assert_eq!(delegated.inventory, answer.inventory);
    }

    pub(in crate::analyzer::rust::hierarchy) fn analyzer_with_files(
        files: &[(&str, &str)],
    ) -> (AnalyzerFixture, RustAnalyzer) {
        let fixture = AnalyzerFixture::new_for_language(Language::Rust, files);
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(&fixture.project_root());
        (fixture, analyzer)
    }

    /// The trait-family edges of one relation, rendered as the declaration
    /// signatures that name each member's impl block -- which is what tells
    /// `impl Greeter for Person::fn greet` apart from the inherent
    /// `impl Person::fn greet` and from `impl Shouter for Robot::fn greet`.
    pub(in crate::analyzer::rust::hierarchy) fn family_edges(
        analyzer: &RustAnalyzer,
        member: &CodeUnit,
        relation: MethodFamilyRelation,
    ) -> Vec<String> {
        let answer = analyzer.member_family(member, None);
        assert!(
            answer.is_proven(),
            "expected a proven family for {}, got {:?} ({:?})",
            member.fq_name(),
            answer.outcome,
            answer.reason
        );
        established_family_edges(&answer, relation)
    }

    pub(in crate::analyzer::rust::hierarchy) fn established_family_edges(
        answer: &MemberFamilyAnswer,
        relation: MethodFamilyRelation,
    ) -> Vec<String> {
        let mut rendered: Vec<String> = answer
            .edges
            .iter()
            .filter(|edge| edge.relation == relation)
            .map(|edge| {
                edge.target
                    .signature()
                    .unwrap_or_else(|| edge.target.short_name())
                    .to_string()
            })
            .collect();
        rendered.sort();
        rendered
    }

    pub(in crate::analyzer::rust::hierarchy) fn definition(
        analyzer: &RustAnalyzer,
        fq_name: &str,
    ) -> CodeUnit {
        analyzer
            .get_definitions(fq_name)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("missing definition for {fq_name}"))
    }

    /// The whole workspace's hierarchy facts, for fixtures that assert about
    /// the relation itself rather than about one question's answer.
    ///
    /// Production never reads the workspace this way any more: every question
    /// is answered from the rows and a bounded file set. These fixtures are
    /// small enough that reading every file is the clearest way to state what
    /// they are checking.
    #[track_caller]
    pub(in crate::analyzer::rust::hierarchy) fn workspace_hierarchy(
        analyzer: &RustAnalyzer,
    ) -> brokk_bifrost_rust::hierarchy::RustHierarchyIndex {
        let scope = AnalyzerQueryScope::new(analyzer);
        let files: Vec<_> = analyzer.get_analyzed_files().into_iter().collect();
        brokk_bifrost_rust::hierarchy::RustHierarchyIndex::read_over(
            analyzer,
            scope.token(),
            &files,
        )
        .expect("published fixture hierarchy")
    }

    pub(in crate::analyzer::rust::hierarchy) fn member_in_impl(
        analyzer: &RustAnalyzer,
        fq_name: &str,
        needle: &str,
    ) -> CodeUnit {
        let mut matches = analyzer
            .get_definitions(fq_name)
            .into_iter()
            .filter(|unit| unit.signature().is_some_and(|text| text.contains(needle)));
        let found = matches
            .next()
            .unwrap_or_else(|| panic!("missing declaration of {fq_name} in {needle}"));
        assert!(
            matches.next().is_none(),
            "{needle} names more than one declaration of {fq_name}"
        );
        found
    }

    fn canonical_type(analyzer: &RustAnalyzer, unit: CodeUnit) -> Option<CodeUnit> {
        let scope = AnalyzerQueryScope::new(analyzer);
        let result = brokk_bifrost_rust::hierarchy::canonical_rust_hierarchy_type(
            analyzer,
            scope.token(),
            unit,
        )
        .expect("published canonical Rust hierarchy facts");
        assert!(
            scope.store_error().is_none(),
            "canonical type query recorded a store error"
        );
        result
    }

    #[test]
    fn canonical_primary_query_keeps_occurrences_and_facts_on_one_blob() {
        use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;
        use std::cell::Cell;

        let source_a = "type Alpha = u8;";
        let source_b = "type Bravo = u8;";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source_a)
            .file("src/other.rs", source_b)
            .build();
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .unwrap();
        let live_paths = Arc::clone(&context.live_paths);
        let analyzer = RustAnalyzer::new_with_config_store_context(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        let file = fixture.file("src/lib.rs");
        let oid_b = live_paths
            .snapshot()
            .oid_for_path(&fixture.file("src/other.rs"))
            .unwrap();
        let calls = Cell::new(0);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let selected = analyzer
            .canonical_rust_primary_source_at(&file, 0..source_a.len(), &|| {
                calls.set(calls.get() + 1);
                // The provider's first check precedes key capture. The store's
                // first check follows it: change the mount before reading rows.
                if calls.get() == 2 {
                    live_paths.refresh([LivePathEntry::overlay(file.clone(), oid_b)]);
                }
                true
            })
            .unwrap();
        assert!(!selected.occurrences.is_empty());
        let names: HashSet<_> = selected
            .facts
            .declaration_units
            .iter()
            .map(|(_, unit)| unit.identifier())
            .collect();
        assert!(
            names.contains("Alpha") && !names.contains("Bravo"),
            "{names:?}"
        );
        let changed = analyzer
            .canonical_rust_primary_source_at(&file, 0..source_b.len(), &|| true)
            .unwrap();
        let names: HashSet<_> = changed
            .facts
            .declaration_units
            .iter()
            .map(|(_, unit)| unit.identifier())
            .collect();
        assert!(
            names.contains("Bravo") && !names.contains("Alpha"),
            "{names:?}"
        );
        assert!(scope.store_error().is_none());
    }

    #[test]
    fn canonical_implementer_names_do_not_cache_cancellation_as_empty() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract {} struct Item; impl Contract for Item {}",
        )]);
        let owner = definition(&analyzer, "Contract");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &owner,
                &[owner.identifier().to_owned()],
                &|| false
            ),
            Err(RustCargoRouteError::Cancelled)
        );
        assert_eq!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &owner,
                &[owner.identifier().to_owned()],
                &|| true
            )
            .unwrap(),
            ["Item".to_owned()].into_iter().collect::<HashSet<_>>()
        );
    }

    #[test]
    fn canonical_impl_member_owners_require_source_alternatives_to_agree() {
        for (second_module, agrees) in [("source", true), ("other", false)] {
            let source = format!(
                r#"
mod source;
mod other;
#[cfg(feature = "first")]
mod local {{
    use crate::source::Contract;
    pub struct Item;
    impl Contract for Item {{ fn run(&self) {{}} }}
}}
#[cfg(not(feature = "first"))]
mod local {{
    use crate::{second_module}::Contract;
    pub struct Item;
    impl Contract for Item {{ fn run(&self) {{}} }}
}}
"#
            );
            let (_fixture, analyzer) = analyzer_with_files(&[
                ("src/lib.rs", &source),
                ("src/source.rs", "pub trait Contract { fn run(&self); }"),
                ("src/other.rs", "pub trait Contract { fn run(&self); }"),
            ]);
            let scope = AnalyzerQueryScope::new(&analyzer);
            let expected = agrees.then(|| definition(&analyzer, "source.Contract"));
            assert_eq!(
                brokk_bifrost_rust::hierarchy::rust_trait_for_impl_member(
                    &analyzer,
                    scope.token(),
                    &definition(&analyzer, "local.Item.run")
                )
                .unwrap(),
                expected,
                "second module: {second_module}"
            );
            assert!(scope.store_error().is_none());
        }
    }

    #[test]
    fn canonical_aliases_preserve_ambiguous_inline_import_targets() {
        // The existing export-target boundary retains only file and name,
        // not an inline module identity. Do not claim a unique alias target
        // when that boundary supplies multiple distinct declarations.
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "mod source { pub struct Item; }\nmod sibling { pub struct Item; }\nmod local { use crate::source::Item; pub type Alias = Item; }",
        )]);
        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "local.Alias")),
            None
        );
    }

    /// Two byte-identical files are one content-addressed blob, so the type
    /// each declares has the same `(blob, source site)` identity. The
    /// trait-implementation rows key each end by its placement as well -- the
    /// file the crate places the declaring module in -- so `one::Runnable` and
    /// `two::Runnable` are two ends, and the readers ask by the `CodeUnit`'s
    /// own file.
    #[test]
    fn rust_hierarchy_keeps_identical_files_distinct() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod one;\npub mod two;\npub mod worker;\n",
            ),
            ("src/one.rs", "pub trait Runnable {}"),
            ("src/two.rs", "pub trait Runnable {}"),
            (
                "src/worker.rs",
                "use crate::one::Runnable;\npub struct Worker;\nimpl Runnable for Worker {}\n",
            ),
        ]);
        let worker = definition(&analyzer, "worker.Worker");
        let ancestors: Vec<String> = analyzer
            .get_direct_ancestors(&worker)
            .definite()
            .iter()
            .map(|unit| unit.fq_name())
            .collect();
        assert_eq!(
            ancestors,
            vec!["one.Runnable".to_string()],
            "the impl names one::Runnable, not both"
        );
        let one = definition(&analyzer, "one.Runnable");
        let two = definition(&analyzer, "two.Runnable");
        assert_eq!(one.source().rel_path(), std::path::Path::new("src/one.rs"));
        assert_eq!(two.source().rel_path(), std::path::Path::new("src/two.rs"));
        assert!(
            analyzer
                .get_direct_descendants(&one)
                .definite()
                .contains(&worker),
            "one::Runnable is implemented by Worker"
        );
        assert!(
            analyzer.get_direct_descendants(&two).definite().is_empty(),
            "two::Runnable is implemented by nothing: {:?}",
            analyzer.get_direct_descendants(&two).definite()
        );
    }

    #[test]
    fn canonical_implementer_names_project_structured_primary_targets() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract {}
struct Item;
struct Wrapper<T>(T);
type Alias = Item;
struct Foo;
struct Bar;
impl Contract for Item {}
impl<'a> Contract for &'a Item {}
impl Contract for Wrapper<u8> {}
impl Contract for Alias {}
impl Contract for (Foo, Bar) {}
struct Negative;
impl !Contract for Negative {}
generate! { struct Generated; impl Contract for Generated {} }
"#,
        )]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &definition(&analyzer, "Contract"),
                &["Contract".to_owned()],
                &|| true,
            )
            .unwrap(),
            ["Item", "Wrapper", "Alias"]
                .into_iter()
                .map(str::to_owned)
                .collect::<HashSet<_>>()
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_file_import_binder_uses_root_even_when_first_item_is_a_module() {
        let source = concat!(
            "mod nested { use wrong::Thing as Chosen; }\n",
            "use actual::Thing as Chosen;\n",
            "fn local() { use local::Thing as Chosen; }\n",
            "wrap! { use embedded::Thing as Chosen; }\n",
            "use future::Item as Later;\n",
        );
        let (fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/lib.rs",
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(!analyzer.declarations(&file).is_empty());
        std::fs::remove_file(file.abs_path()).unwrap();
        let binder = brokk_bifrost_rust::graph_support::canonical_rust_file_import_binder(
            &analyzer,
            &file,
            &|| true,
        )
        .unwrap();
        let chosen = binder.bindings.get("Chosen").expect("root alias");
        assert_eq!(chosen.module_specifier, "actual", "{binder:?}");
        assert_eq!(chosen.imported_name.as_deref(), Some("Thing"), "{binder:?}");
        assert!(binder.bindings.contains_key("Later"), "{binder:?}");
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_file_import_binder_distinguishes_empty_cancelled_and_unavailable() {
        let (fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", "")]);
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/lib.rs",
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(matches!(
            brokk_bifrost_rust::graph_support::canonical_rust_file_import_binder(
                &analyzer,
                &file,
                &|| false
            ),
            Err(RustCargoRouteError::Cancelled)
        ));
        let binder = brokk_bifrost_rust::graph_support::canonical_rust_file_import_binder(
            &analyzer,
            &file,
            &|| true,
        )
        .unwrap();
        assert!(binder.bindings.is_empty(), "{binder:?}");
        assert!(scope.store_error().is_none());
        drop(scope);

        // Use a fresh analyzer so a successful bounded fact cache cannot mask
        // the deliberately missing publication witness.
        let (fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", "use dep::Thing;")]);
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/lib.rs",
        );
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        assert!(
            brokk_bifrost_rust::graph_support::canonical_rust_file_import_binder(
                &analyzer,
                &file,
                &|| true
            )
            .is_err()
        );
    }
    #[test]
    fn canonical_implementer_names_use_scoped_trait_identity() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/source.rs", "pub trait Contract<T> {}"),
            (
                "src/lib.rs",
                r#"
mod source;
mod local {
    use crate::source::Contract as Imported;
    pub struct Item;
    impl Imported<u8> for Item {}
}
mod other {
    pub trait Contract<T> {}
    pub struct Unrelated;
    impl Contract<u8> for Unrelated {}
}
"#,
            ),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &definition(&analyzer, "source.Contract"),
                &["Contract".to_owned()],
                &|| true,
            )
            .unwrap(),
            ["Item".to_owned()].into_iter().collect::<HashSet<_>>()
        );
    }
    #[test]
    fn canonical_implementer_names_propagate_unavailable_publication() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract {} struct Item; impl Contract for Item {}",
        )]);
        let owner = definition(&analyzer, "Contract");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &owner,
                &[owner.identifier().to_owned()],
                &|| true
            )
            .is_err()
        );
    }
    #[test]
    fn canonical_trait_member_enumeration_uses_scoped_structured_heads() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
mod left {
    pub trait Contract<T> { fn run(&self); }
    pub struct Item;
    impl Contract<u8> for Item { fn run(&self) {} }
}
mod right {
    pub trait Contract<T> { fn run(&self); }
    pub struct Item;
    impl Contract<u8> for Item { fn run(&self) {} }
}
"#,
        )]);
        for module in ["left", "right"] {
            assert_eq!(
                analyzer
                    .rust_trait_member_implementations(&definition(
                        &analyzer,
                        &format!("{module}.Contract.run")
                    ))
                    .unwrap(),
                Some(vec![definition(&analyzer, &format!("{module}.Item.run"))])
            );
        }
    }
    #[test]
    fn canonical_trait_member_enumeration_deduplicates_primary_source_alternatives() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); }
struct Item;
#[cfg(first)] impl Contract for Item { fn run(&self) {} }
#[cfg(second)] impl Contract for Item { fn run(&self) {} }
generate! { struct Generated; impl Contract for Generated { fn run(&self) {} } }
struct Negative;
impl !Contract for Negative { fn run(&self) {} }
"#,
        )]);
        assert_eq!(
            analyzer
                .rust_trait_member_implementations(&definition(&analyzer, "Contract.run"))
                .unwrap(),
            Some(vec![definition(&analyzer, "Item.run")])
        );
    }
    #[test]
    fn canonical_trait_member_enumeration_preserves_known_malformed_body_members() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn known(&self); type Output; }
struct Item;
impl Contract for Item {
    fn known(&self) {}
    type Output = Item;
    fn malformed(&self, value: );
}
"#,
        )]);
        for (member, implementation) in [
            ("Contract.known", "Item.known"),
            ("Contract.Output", "Item.Output"),
        ] {
            assert_eq!(
                analyzer
                    .rust_trait_member_implementations(&definition(&analyzer, member))
                    .unwrap(),
                Some(vec![definition(&analyzer, implementation)])
            );
        }
    }
    #[test]
    fn canonical_trait_queries_do_not_reopen_frozen_source() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; impl Contract for Item { fn run(&self) {} }",
        )]);
        let owner = definition(&analyzer, "Contract");
        let member = definition(&analyzer, "Contract.run");
        let implementation = definition(&analyzer, "Item.run");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(analyzer.declarations(member.source()).contains(&member));
        std::fs::remove_file(member.source().abs_path()).unwrap();
        assert_eq!(
            brokk_bifrost_rust::graph_support::trait_implementer_names(
                &analyzer,
                scope.token(),
                &owner,
                &[owner.identifier().to_owned()],
                &|| true,
            )
            .unwrap(),
            ["Item".to_owned()].into_iter().collect::<HashSet<_>>()
        );
        assert_eq!(
            brokk_bifrost_rust::graph_support::rust_trait_member_implementations(
                &analyzer,
                scope.token(),
                &member,
                &|owner| vec![owner.identifier().to_owned()],
            )
            .unwrap(),
            Some(
                brokk_bifrost_rust::graph_support::RustTraitMemberImplementations {
                    implementations: vec![implementation],
                    gaps: vec![]
                }
            )
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_trait_member_enumeration_propagates_unavailable_publication() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; impl Contract for Item { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Contract.run");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        assert!(analyzer.rust_trait_member_implementations(&member).is_err());
    }
    #[test]
    fn canonical_impl_member_owners_include_nested_macro_source() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); const LIMIT: usize; }
outer! { inner! {
    struct Item;
    impl Contract for Item {
        fn run(&self) {}
        const LIMIT: usize = 1;
    }
} }
"#,
        )]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        for name in ["Item.run", "Item.LIMIT"] {
            assert_eq!(
                brokk_bifrost_rust::hierarchy::rust_trait_for_impl_member(
                    &analyzer,
                    scope.token(),
                    &definition(&analyzer, name)
                )
                .unwrap(),
                Some(definition(&analyzer, "Contract")),
                "{name}"
            );
        }
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_impl_member_owners_keep_primary_imports_for_embedded_trees() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/source.rs", "pub trait Contract { fn run(&self); }"),
            ("src/other.rs", "pub trait Contract { fn run(&self); }"),
            (
                "src/lib.rs",
                r#"
mod source;
mod other;
mod surrounding {
    use crate::source::Contract;
    outer! { inner! {
        use crate::other::Contract;
        pub struct Item;
        impl Contract for Item { fn run(&self) {} }
    } }
}
"#,
            ),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            brokk_bifrost_rust::hierarchy::rust_trait_for_impl_member(
                &analyzer,
                scope.token(),
                &definition(&analyzer, "surrounding.Item.run")
            )
            .unwrap(),
            Some(definition(&analyzer, "source.Contract"))
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_impl_member_owner_does_not_reopen_source_in_frozen_query() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; impl Contract for Item { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Item.run");
        let expected = definition(&analyzer, "Contract");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(analyzer.declarations(member.source()).contains(&member));
        std::fs::remove_file(member.source().abs_path()).unwrap();
        assert_eq!(
            brokk_bifrost_rust::hierarchy::rust_trait_for_impl_member(
                &analyzer,
                scope.token(),
                &member
            )
            .unwrap(),
            Some(expected)
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_alias_resolution_does_not_reopen_source_in_frozen_query() {
        let (_fixture, analyzer) =
            analyzer_with_files(&[("src/lib.rs", "pub struct Item; pub type Alias = Item;")]);
        let alias = definition(&analyzer, "Alias");
        let target = definition(&analyzer, "Item");
        // Freeze the ordinary request's live declaration identity first.
        // Removing a file before opening a request would change that request's
        // inventory, rather than isolate the alias reader's source dependency.
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(analyzer.declarations(alias.source()).contains(&alias));
        std::fs::remove_file(alias.source().abs_path()).unwrap();
        assert_eq!(
            brokk_bifrost_rust::hierarchy::canonical_rust_hierarchy_type(
                &analyzer,
                scope.token(),
                alias
            )
            .unwrap(),
            Some(target)
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_aliases_reject_associated_paths_and_non_reference_wrappers() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub struct Outer<T>(T);
pub struct Item;
pub type Associated = Outer<u8>::Assoc;
pub type Reference = &Item;
pub type Pointer = *const Item;
pub type Array = [Item; 1];
pub type Slice = [Item];
"#,
        )]);

        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "Associated")),
            None,
            "an associated path must not collapse to its nominal outer type"
        );
        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "Reference")),
            Some(definition(&analyzer, "Item"))
        );
        for alias in ["Pointer", "Array", "Slice"] {
            assert_eq!(
                canonical_type(&analyzer, definition(&analyzer, alias)),
                None,
                "unsupported wrapper {alias} must not resolve to Item"
            );
        }
    }
    #[test]
    fn canonical_alias_alternatives_agree_only_when_their_targets_agree() {
        let (_fixture, agreeing) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub struct Item;
#[cfg(feature = "one")]
pub type Alias = Item;
#[cfg(not(feature = "one"))]
pub type Alias = Item;
"#,
        )]);
        assert_eq!(
            canonical_type(&agreeing, definition(&agreeing, "Alias")),
            Some(definition(&agreeing, "Item"))
        );

        let (_fixture, disagreeing) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub struct Item;
pub struct Other;
#[cfg(feature = "one")]
pub type Alias = Item;
#[cfg(not(feature = "one"))]
pub type Alias = Other;
"#,
        )]);
        assert_eq!(
            canonical_type(&disagreeing, definition(&disagreeing, "Alias")),
            None,
            "different source alternatives must not certify one target"
        );
    }
    #[test]
    fn embedded_aliases_are_not_promoted_into_the_primary_hierarchy() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub struct Item;
wrap! {
    pub type Hidden = Item;
}
"#,
        )]);

        let file = analyzer.get_analyzed_files().into_iter().next().unwrap();
        let hidden = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "Hidden")
            .expect("embedded alias remains a source declaration");
        assert_eq!(canonical_type(&analyzer, hidden), None);
    }
    #[test]
    fn canonical_aliases_use_the_local_inline_module_import_scope() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                r#"
mod source;
mod sibling;
mod local {
    use crate::source::Item;
    pub type Alias = Item;
}
mod inline {
    pub struct Item;
    pub type Alias = Item;
}
mod outer {
    pub mod inner {
        pub struct Item;
        pub type Alias = Item;
    }
}
"#,
            ),
            ("src/source.rs", "pub struct Item;"),
            ("src/sibling.rs", "pub struct Item;"),
        ]);

        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "local.Alias")),
            Some(definition(&analyzer, "source.Item"))
        );
        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "inline.Alias")),
            Some(definition(&analyzer, "inline.Item"))
        );
        assert_eq!(
            canonical_type(&analyzer, definition(&analyzer, "outer.inner.Alias")),
            Some(definition(&analyzer, "outer.inner.Item"))
        );
    }
    #[test]
    fn canonical_aliases_resolve_structured_qualified_paths() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
mod outer {
    pub struct Item;
    pub mod inner {
        pub struct Item;
        pub type Local = self::Item;
        pub type Parent = super::Item;
        pub type Rooted = crate::outer::Item;
    }
}
mod local {
    use crate::outer;
    pub type Imported = outer::inner::Item;
}
"#,
        )]);
        for (alias, target) in [
            ("outer.inner.Local", "outer.inner.Item"),
            ("outer.inner.Parent", "outer.Item"),
            ("outer.inner.Rooted", "outer.Item"),
            ("local.Imported", "outer.inner.Item"),
        ] {
            assert_eq!(
                canonical_type(&analyzer, definition(&analyzer, alias)),
                Some(definition(&analyzer, target)),
                "{alias}"
            );
        }
    }
    #[test]
    fn hierarchy_preserves_enclosing_cancellation() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Runnable {} struct Worker; impl Runnable for Worker {}",
        )]);
        let worker = definition(&analyzer, "Worker");
        let runnable = definition(&analyzer, "Runnable");
        let outer_token = CancellationToken::new();
        let _outer = AnalyzerQueryScope::with_cancellation(&analyzer, &outer_token);
        let fresh = CancellationToken::new();
        let scoped =
            brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope::whole_workspace(
                &fresh,
            );
        outer_token.cancel();
        assert!(!analyzer.get_direct_ancestors(&worker).open.is_empty());
        assert!(!analyzer.get_direct_descendants(&runnable).open.is_empty());
        assert!(
            !analyzer
                .get_direct_descendants_within(&runnable, &scoped)
                .unwrap()
                .open
                .is_empty()
        );
        assert!(
            !analyzer
                .get_direct_ancestors_within(&worker, &scoped)
                .unwrap()
                .open
                .is_empty()
        );
        fresh.cancel();
        assert!(matches!(
            analyzer.get_direct_descendants_within(&runnable, &scoped),
            Err(Cancelled)
        ));
        assert!(matches!(
            analyzer.get_direct_ancestors_within(&worker, &scoped),
            Err(Cancelled)
        ));
    }

    #[test]
    fn workspace_hierarchy_enclosing_cancellation_is_open() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Rust,
            &[(
                "src/lib.rs",
                "trait Runnable {} struct Worker; impl Runnable for Worker {}",
            )],
        );
        let analyzer = fixture.analyzer.analyzer();
        let runnable = analyzer
            .get_definitions("Runnable")
            .into_iter()
            .next()
            .unwrap();
        let worker = analyzer
            .get_definitions("Worker")
            .into_iter()
            .next()
            .unwrap();
        let token = CancellationToken::new();
        let _outer = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        token.cancel();
        let provider = analyzer.type_hierarchy_provider().unwrap();
        assert!(!provider.get_direct_descendants(&runnable).open.is_empty());
        assert!(!provider.get_direct_ancestors(&worker).open.is_empty());
    }

    #[test]
    fn forward_associated_type_records_reexport_dependencies() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "mod traits; mod reexport; use crate::reexport::Runner; struct Service; impl Runner for Service { type Output = i32; }",
            ),
            (
                "src/traits.rs",
                "pub trait First { type Output; } pub trait Second { type Output; }",
            ),
            ("src/reexport.rs", "pub use crate::traits::First as Runner;"),
        ]);
        let member = definition(&analyzer, "Service.Output");
        let declaration = definition(&analyzer, "traits.First.Output");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (result, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || rust_member_implements_of(&analyzer, scope.token(), &member).unwrap(),
            );
        let RustMemberImplements::Proven(edges) = result else {
            panic!("expected forward edge: {result:?}")
        };
        assert_eq!(
            edges
                .into_iter()
                .map(|edge| edge.member)
                .collect::<Vec<_>>(),
            vec![declaration]
        );
        let keys = ledger.keys();
        assert!(!keys.is_empty());
        assert!(keys.iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/reexport.rs")), "{keys:?}");
        assert!(
            !keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustBoundTraitImplInventory
                        | LookupKind::RustUnresolvedTraitImplInventory
                        | LookupKind::RustMacroExpansionInventory,
                    ..
                }
            )),
            "{keys:?}"
        );
    }

    #[test]
    fn forward_associated_type_respects_asymmetric_mounts() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"asymmetric\"\nversion = \"0.1.0\"\n[lib]\npath = \"src/lib.rs\"\n[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Runner { type Output; } #[path = \"shared.rs\"] pub mod lib_inner;",
            ),
            (
                "src/main.rs",
                "#[path = \"shared.rs\"] mod bin_inner; fn main() {}",
            ),
            (
                "src/shared.rs",
                "use super::Runner; pub struct Service; impl Runner for Service { type Output = i32; }",
            ),
        ]);
        let a = definition(&analyzer, "asymmetric.lib_inner.Service.Output");
        let b = definition(&analyzer, "asymmetric.bin_inner.Service.Output");
        assert!(a.has_multiple_rust_placements(), "{a:?}");
        assert!(b.has_multiple_rust_placements(), "{b:?}");
        let declaration = definition(&analyzer, "asymmetric.Runner.Output");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (result, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || rust_member_implements_of(&analyzer, scope.token(), &a).unwrap(),
            );
        let RustMemberImplements::Proven(edges) = result else {
            panic!("expected forward edge: {result:?}")
        };
        assert_eq!(
            edges
                .into_iter()
                .map(|edge| edge.member)
                .collect::<Vec<_>>(),
            vec![declaration]
        );
        assert!(
            !ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustBoundTraitImplInventory
                        | LookupKind::RustUnresolvedTraitImplInventory
                        | LookupKind::RustMacroExpansionInventory,
                    ..
                }
            )),
            "{:?}",
            ledger.keys()
        );
        assert_eq!(
            rust_member_implements_of(&analyzer, scope.token(), &b).unwrap(),
            RustMemberImplements::NotEnumerable(Vec::new())
        );
    }

    #[test]
    fn forward_associated_type_resolves_trait_outside_same_file_submodule() {
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Runner { type Output; } mod inner { pub struct Service; impl super::Runner for Service { type Output = i32; } }",
        )]);
        let member = definition(&analyzer, "inner.Service.Output");
        let declaration = definition(&analyzer, "Runner.Output");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let result = rust_member_implements_of(&analyzer, scope.token(), &member).unwrap();
        let RustMemberImplements::Proven(edges) = result else {
            panic!("expected forward edge: {result:?}")
        };
        assert_eq!(
            edges
                .into_iter()
                .map(|edge| edge.member)
                .collect::<Vec<_>>(),
            vec![declaration]
        );
    }

    #[test]
    fn forward_associated_type_preserves_multi_mounted_trait_binding() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub trait Runner { type Output; } #[path = \"shared.rs\"] mod a; #[path = \"shared.rs\"] mod b;",
            ),
            (
                "src/shared.rs",
                "use crate::Runner; pub struct Service; impl Runner for Service { type Output = i32; }",
            ),
        ]);
        let member = definition(&analyzer, "a.Service.Output");
        let declaration = definition(&analyzer, "Runner.Output");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (result, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || rust_member_implements_of(&analyzer, scope.token(), &member).unwrap(),
            );
        let RustMemberImplements::Proven(edges) = result else {
            panic!("expected forward edge: {result:?}")
        };
        assert_eq!(
            edges
                .into_iter()
                .map(|edge| edge.member)
                .collect::<Vec<_>>(),
            vec![declaration]
        );
        assert!(
            !ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustBoundTraitImplInventory
                        | LookupKind::RustUnresolvedTraitImplInventory
                        | LookupKind::RustMacroExpansionInventory,
                    ..
                }
            )),
            "{:?}",
            ledger.keys()
        );
    }

    #[test]
    fn forward_associated_type_ignores_unrelated_blanket_impl() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "mod other; trait Runner { type Output; } struct Service; impl Runner for Service { type Output = i32; }",
            ),
            (
                "src/other.rs",
                "use crate::Runner; impl<T> Runner for Box<T> { type Output = (); }",
            ),
        ]);
        let implementation = definition(&analyzer, "Service.Output");
        let declaration = definition(&analyzer, "Runner.Output");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (edges, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || {
                    brokk_bifrost_rust::hierarchy::rust_member_implements_of(
                        &analyzer,
                        scope.token(),
                        &implementation,
                    )
                    .unwrap()
                },
            );
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        assert!(
            !ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustBoundTraitImplInventory
                        | LookupKind::RustUnresolvedTraitImplInventory
                        | LookupKind::RustMacroExpansionInventory,
                    ..
                }
            )),
            "{:?}",
            ledger.keys()
        );
        let brokk_bifrost_rust::hierarchy::RustMemberImplements::Proven(edges) = edges else {
            panic!("expected proven forward edge: {edges:?}");
        };
        assert_eq!(
            edges
                .into_iter()
                .map(|edge| edge.member)
                .collect::<Vec<_>>(),
            vec![declaration]
        );
    }
    #[test]
    fn forward_associated_type_reports_incomplete_trait_table() {
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, languages::LanguageSupport};
        use brokk_bifrost_analysis::navigation::NavigationOperation;
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Runner { make_items!(); type Output; } struct Service; impl Runner for Service { type Output = i32; }",
        )]);
        let member = definition(&analyzer, "Service.Output");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let family = rust_member_implements_of(&analyzer, scope.token(), &member).unwrap();
        assert!(
            matches!(family, RustMemberImplements::NotEnumerable(ref edges) if edges.len() == 1)
        );
        let targets = super::super::RustSupport
            .definition_associated_navigation_targets(
                &analyzer,
                scope.token(),
                member.clone(),
                NavigationOperation::Declaration,
            )
            .unwrap();
        assert_eq!(targets.targets.len(), 1);
        assert_eq!(
            targets.targets[0].code_unit,
            definition(&analyzer, "Runner.Output")
        );
        assert!(scope.captured_read_incompleteness().iter().any(|reason| matches!(reason, QueryReadIncomplete::SemanticEvidenceGap(message) if message.contains("could not enumerate the owning trait member table"))));
    }
    #[test]
    #[hardwon("#13148: cancellation during associated navigation returned a fallback target")]
    fn associated_navigation_cancellation_clears_targets() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupOutcome, DefinitionLookupStatus,
        };
        use brokk_bifrost_analysis::navigation::NavigationOperation;
        let (fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Runner { type Output; } struct Service; impl Runner for Service { type Output = i32; }",
        )]);
        let member = definition(&analyzer, "Service.Output");
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/lib.rs",
        );
        let cancellation = CancellationToken::default();
        let scope = AnalyzerQueryScope::with_cancellation(&analyzer, &cancellation);
        let resolved = DefinitionLookupOutcome {
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::Resolved,
            reference: None,
            definitions: vec![member],
            lexical_definition: None,
            diagnostics: Vec::new(),
        };
        let (answer, hits) = crate::analyzer::rust::test_support::with_cancelled_hierarchy_facts(
            file.clone(),
            || {
                brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::navigation(
                    &analyzer,
                    &file,
                    resolved,
                    NavigationOperation::Declaration,
                )
            },
        );
        assert!(hits > 0, "the trait lookup must run before cancellation");
        assert!(cancellation.is_cancelled());
        assert_eq!(answer.status, DefinitionLookupStatus::Cancelled);
        assert!(answer.targets.is_empty(), "{answer:?}");
        assert!(scope.store_error().is_none());
    }

    #[test]
    fn forward_associated_type_blanket_impl_reports_incomplete() {
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, languages::LanguageSupport};
        use brokk_bifrost_analysis::navigation::NavigationOperation;
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Runner { type Output; } impl<T> Runner for T { type Output = (); }",
        )]);
        let member = definition(&analyzer, "T.Output");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert_eq!(
            rust_member_implements_of(&analyzer, scope.token(), &member).unwrap(),
            RustMemberImplements::NotEnumerable(Vec::new())
        );
        let targets = super::super::RustSupport
            .definition_associated_navigation_targets(
                &analyzer,
                scope.token(),
                member.clone(),
                NavigationOperation::Declaration,
            )
            .unwrap();
        assert_eq!(targets.targets.len(), 1);
        assert_eq!(targets.targets[0].code_unit, member);
        assert!(scope.captured_read_incompleteness().iter().any(|reason| matches!(reason, QueryReadIncomplete::SemanticEvidenceGap(message) if message.contains("could not enumerate the owning trait member table"))));
    }
    #[test]
    fn forward_associated_type_distinguishes_unresolved_and_inherent_impls() {
        use brokk_bifrost_rust::hierarchy::{RustMemberImplements, rust_member_implements_of};
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "struct Service; impl Missing for Service { type Output = i32; } struct Other; impl Other { type Value = i32; }",
        )]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let unresolved = definition(&analyzer, "Service.Output");
        let inherent = definition(&analyzer, "Other.Value");
        assert_eq!(
            rust_member_implements_of(&analyzer, scope.token(), &unresolved).unwrap(),
            RustMemberImplements::NotEnumerable(Vec::new())
        );
        assert_eq!(
            rust_member_implements_of(&analyzer, scope.token(), &inherent).unwrap(),
            RustMemberImplements::NotTracked
        );
    }
    #[test]
    fn incomplete_rust_inventory_opens_hierarchy_answers() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"partial\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "mod missing;\npub trait Runnable { fn run(&self); }\npub struct Worker;\nimpl Runnable for Worker { fn run(&self) {} }\n").unwrap();
        let analyzer = crate::test_support::rust_analyzer(&root);
        let runnable = definition(&analyzer, "partial.Runnable");
        let worker = definition(&analyzer, "partial.Worker");
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let descendants = analyzer.get_direct_descendants(&runnable);
        assert!(
            descendants
                .open
                .contains(&HierarchyOpenReason::DescendantIndexUnavailable),
            "{descendants:?}"
        );
        assert!(
            descendants.definite().contains(&worker),
            "known descendants must survive: {descendants:?}"
        );
        let ancestors = analyzer.get_direct_ancestors(&worker);
        assert!(!ancestors.open.is_empty(), "{ancestors:?}");
        assert!(
            ancestors.definite().contains(&runnable),
            "known ancestors must survive: {ancestors:?}"
        );
        let method = definition(&analyzer, "partial.Runnable.run");
        let family = analyzer.member_family(&method, None);
        assert_eq!(
            family.outcome,
            MemberFamilyOutcome::Incomplete,
            "{family:?}"
        );
        let implementation = definition(&analyzer, "partial.Worker.run");
        assert!(
            family
                .edges
                .iter()
                .any(|edge| edge.relation == MethodFamilyRelation::ImplementedBy
                    && edge.target == implementation),
            "{family:?}"
        );
        assert!(!outer.captured_read_incompleteness().is_empty());
        let token = CancellationToken::new();
        let query_scope =
            brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope::whole_workspace(
                &token,
            );
        {
            let capture = AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(
                &analyzer,
                query_scope.cancellation(),
            );
            let active = analyzer
                .active_query_cancellation()
                .expect("scope installs cancellation");
            assert!(!active.is_cancelled());
            token.cancel();
            assert!(active.is_cancelled());
            drop(capture);
        }
        assert!(matches!(
            analyzer.get_direct_descendants_within(&runnable, &query_scope),
            Err(Cancelled)
        ));
    }
    #[test]
    fn unsealed_rust_source_opens_empty_descendant_answer() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"partial\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "mod other;\npub trait Runnable {}\npub struct Worker;\nimpl Runnable for Worker {}\n",
        )
        .unwrap();
        std::fs::write(root.join("src/other.rs"), "pub struct Other;\n").unwrap();
        let analyzer = crate::test_support::rust_analyzer(&root);
        let runnable = definition(&analyzer, "partial.Runnable");
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        );
        store.conn.execute_fixture(|conn| -> brokk_bifrost_store::analyzer::store::Result<()> {
            conn.execute_batch("DROP TRIGGER source_fact_manifests_no_reopen")?;
            let changed = conn.execute("UPDATE source_fact_manifests SET publication_state='building' WHERE blob_id IN (SELECT b.id FROM blobs b JOIN workspace_file_versions f ON f.blob_oid=b.blob_oid AND f.lang=b.lang WHERE f.rel_path='src/other.rs')", [])?;
            assert_eq!(changed, 1);
            Ok(())
        }).unwrap();
        let answer = analyzer.get_direct_descendants(&runnable);
        assert!(answer.definite().is_empty(), "{answer:?}");
        assert!(
            answer
                .open
                .contains(&HierarchyOpenReason::DescendantIndexUnavailable),
            "{answer:?}"
        );
    }
    #[test]
    fn unpublished_rust_summaries_open_empty_descendant_answer() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"partial\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub trait Runnable {}\npub struct Worker;\nimpl Runnable for Worker {}\n",
        )
        .unwrap();
        let analyzer = crate::test_support::rust_analyzer(&root);
        let runnable = definition(&analyzer, "partial.Runnable");
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        );
        store.conn.execute_fixture(|conn| -> brokk_bifrost_store::analyzer::store::Result<()> {
            let changed = conn.execute("UPDATE resolution_unit_summaries SET publication_state='building', output_digest=NULL WHERE publication_state='complete'", [])?;
            assert!(changed > 0);
            Ok(())
        }).unwrap();
        let answer = analyzer.get_direct_descendants(&runnable);
        assert!(answer.definite().is_empty(), "{answer:?}");
        assert!(
            answer
                .open
                .contains(&HierarchyOpenReason::DescendantIndexUnavailable),
            "{answer:?}"
        );
    }
    #[test]
    fn warm_query_indexes_catches_up_the_usage_facts_and_the_hierarchy_still_answers() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Runnable {}
pub struct Worker;
impl Runnable for Worker {}
"#,
        )]);

        assert!(!analyzer.query_indexes_warm());
        assert!(!analyzer.rust_usage_facts_warm());

        analyzer.warm_query_indexes();

        assert!(analyzer.query_indexes_warm());
        assert!(analyzer.rust_usage_facts_warm());

        let runnable = definition(&analyzer, "Runnable");
        let worker = definition(&analyzer, "Worker");
        assert_eq!(
            analyzer.get_direct_ancestors(&worker).definite(),
            vec![runnable]
        );
    }
    #[test]
    #[hardwon("5b97df261c51: failed hierarchy publication is not cached as an empty family")]
    fn failed_hierarchy_publication_is_not_cached_as_an_empty_family() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "mod contracts;\nuse contracts::Runnable;\npub struct Worker;\nimpl Runnable for Worker { fn run(&self) {} }\n")
            .file("src/contracts.rs", "pub trait Runnable { fn run(&self); }\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let member = definition(&analyzer, "contracts.Runnable.run");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let answer = analyzer.member_family(&member, None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
        assert!(scope.store_error().is_some());
    }
    #[test]
    #[hardwon("65ce5f18a2ec: blanket impl parameter does not resolve to same named workspace type")]
    fn blanket_impl_parameter_does_not_resolve_to_same_named_workspace_type() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Marker {
    fn mark(&self) -> u32;
}

pub trait Counted {
    fn count(&self) -> u32;
}

pub struct T;
pub struct Thing;

impl<T: Clone> Marker for T {
    fn mark(&self) -> u32 {
        0
    }
}

impl Counted for Thing {
    fn count(&self) -> u32 {
        1
    }
}
"#,
        )]);

        let marker = definition(&analyzer, "Marker");
        let same_named_type = definition(&analyzer, "T");
        assert!(
            !hierarchy_has_trait_implementation_relation(
                &workspace_hierarchy(&analyzer),
                "T",
                "Marker",
            ),
            "the impl type parameter shadows the same-named workspace type"
        );
        assert!(
            analyzer
                .get_direct_ancestors(&same_named_type)
                .definite()
                .is_empty(),
            "the workspace type must not inherit a trait implemented for the blanket parameter"
        );
        assert!(
            !analyzer
                .get_direct_descendants(&marker)
                .definite()
                .contains(&same_named_type),
            "the blanket parameter must not become a concrete trait descendant"
        );

        let counted = definition(&analyzer, "Counted");
        let thing = definition(&analyzer, "Thing");
        assert!(hierarchy_has_trait_implementation_relation(
            &workspace_hierarchy(&analyzer),
            "Thing",
            "Counted",
        ));
        assert_eq!(
            analyzer.get_direct_ancestors(&thing).definite(),
            vec![counted.clone()],
            "a concrete impl in the same file remains indexed"
        );
        assert!(
            analyzer
                .get_direct_descendants(&counted)
                .definite()
                .contains(&thing)
        );

        let mark = definition(&analyzer, "Marker.mark");
        let family = analyzer.member_family(&mark, None);
        assert!(
            !family.is_proven(),
            "the blanket impl must still make its trait family unenumerable"
        );
        assert!(family.edges.is_empty());
    }
}

#[cfg(test)]
mod member_family_tests {

    use crate::analyzer::rust::hierarchy::tests::analyzer_with_files;

    use crate::analyzer::rust::hierarchy::tests::definition;

    use crate::analyzer::rust::hierarchy::tests::{established_family_edges, family_edges};

    use crate::analyzer::rust::hierarchy::tests::member_in_impl;

    use crate::analyzer::rust::hierarchy::*;
    use brokk_bifrost_test_macros::hardwon;

    const CONTRACTS: &str = r#"
pub trait Greeter {
    fn greet(&self) -> String;
}

pub trait Shouter {
    fn greet(&self) -> String;
}
"#;

    const PERSON: &str = r#"
use crate::contracts::Greeter;

pub struct Person;

impl Person {
    pub fn greet(&self) -> String {
        String::from("inherent")
    }
}

impl Greeter for Person {
    fn greet(&self) -> String {
        String::from("person")
    }
}
"#;

    const ROBOT: &str = r#"
use crate::contracts::{Greeter, Shouter};

pub struct Robot;

impl Greeter for Robot {
    fn greet(&self) -> String {
        String::from("robot")
    }
}

impl Shouter for Robot {
    fn greet(&self) -> String {
        String::from("shout")
    }
}
"#;

    fn cross_file_workspace() -> (
        brokk_bifrost_analysis::test_support::AnalyzerFixture,
        RustAnalyzer,
    ) {
        analyzer_with_files(&[
            ("src/contracts.rs", CONTRACTS),
            ("src/person.rs", PERSON),
            ("src/robot.rs", ROBOT),
        ])
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn a_different_traits_same_named_method_is_not_an_implementor() {
        let (_fixture, analyzer) = cross_file_workspace();
        let shouter = definition(&analyzer, "contracts.Shouter.greet");

        assert_eq!(
            family_edges(&analyzer, &shouter, MethodFamilyRelation::ImplementedBy),
            vec!["impl Shouter for Robot::fn greet(&self) -> String { ... }".to_string()],
            "`Robot` implements both traits with a same-named method; only the \
             member written in this trait's impl block answers this trait"
        );
    }

    #[test]
    fn canonical_primary_impls_do_not_bind_generic_parameters_to_workspace_types() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); }
struct T;
impl<T> Contract for T { fn run(&self) {} }
"#,
        )]);
        let concrete = definition(&analyzer, "T");
        assert!(
            analyzer
                .get_direct_ancestors(&concrete)
                .definite()
                .is_empty()
        );
        for name in ["Contract.run", "T.run"] {
            let answer = analyzer.member_family(&definition(&analyzer, name), None);
            assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete, "{name}");
            assert!(answer.edges.is_empty());
        }
    }

    #[test]
    fn canonical_primary_impls_do_not_turn_negative_impls_into_positive_relations() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; impl !Contract for Item {}",
        )]);
        assert!(
            analyzer
                .get_direct_ancestors(&definition(&analyzer, "Item"))
                .definite()
                .is_empty()
        );
        let answer = analyzer.member_family(&definition(&analyzer, "Contract.run"), None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
        assert!(answer.edges.is_empty());
    }

    /// A blanket impl has no trait-implementation row and no unresolved-impl
    /// row, so a trait-bounded walk never reads the file it is in unless that
    /// is the trait's own file or a file one of the trait's rows names.
    #[test]
    #[ignore = "finds real bug: a blanket impl outside the trait's own file is invisible to the \
                row-bounded member walk, so the family answers Proven"]
    fn a_blanket_impl_in_another_file_answers_unproven() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/lib.rs", "pub mod marker;\npub mod blanket;\n"),
            (
                "src/marker.rs",
                "pub trait Marker {\n    fn mark(&self) -> u32;\n}\n",
            ),
            (
                "src/blanket.rs",
                "use crate::marker::Marker;\n\
                 impl<T: Clone> Marker for T {\n    fn mark(&self) -> u32 {\n        0\n    }\n}\n",
            ),
        ]);

        let mark = definition(&analyzer, "marker.Marker.mark");
        let answer = analyzer.member_family(&mark, None);
        assert!(
            !answer.is_proven(),
            "a blanket impl outside the trait's file still covers types no \
             workspace scan enumerates"
        );
        assert!(answer.edges.is_empty());
    }

    #[test]
    #[hardwon("#13148: an open trait family discarded established implementations in later files")]
    fn open_family_retains_later_implementations_and_cancellation_is_incomplete() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); generated!(); }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; pub struct Item; impl Contract for Item { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let answer = analyzer.member_family(&member, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert!(answer.reason.is_some());
        assert!(answer.roots.is_empty());
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl Contract for Item::fn run(&self) { ... }".to_string()]
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        let checks = std::cell::Cell::new(0usize);
        let result = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
            &analyzer,
            scope.token(),
            &member,
            &|| {
                checks.set(checks.get() + 1);
                checks.get() < 4
            },
        );
        assert!(
            matches!(result, Err(RustCargoRouteError::Cancelled)),
            "{result:?}"
        );
        assert!(scope.store_error().is_none());
        let resumed = analyzer.member_family(&member, None);
        assert_eq!(answer.edges, resumed.edges);
        assert_eq!(answer.outcome, resumed.outcome);
        for allowance in 0..8 {
            let token = CancellationToken::cancel_after_checks_for_test(allowance);
            let capture = AnalyzerQueryScope::new(&analyzer);
            let cancelled_answer = analyzer.member_family(&member, Some(&token));
            if token.cancel_after_checks_tripped_for_test() {
                assert_eq!(cancelled_answer.outcome, MemberFamilyOutcome::Incomplete);
                assert_eq!(
                    cancelled_answer.reason,
                    Some(MemberFamilyReason::HierarchyTruncated)
                );
                assert!(cancelled_answer.edges.is_empty());
            }
            assert!(
                capture.store_error().is_none(),
                "allowance={allowance}: {:?}",
                capture.store_error()
            );
        }
    }

    #[test]
    #[hardwon("#13148: an exhausted member-pair budget kept reading later files")]
    fn family_pair_cap_stops_before_later_files() {
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); } pub struct First; pub struct Second; impl Contract for First { fn run(&self) {} } impl Contract for Second { fn run(&self) {} }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; pub struct Last; impl Contract for Last { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let later = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/later.rs",
        );
        let (answer, hits) =
            crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts_after(
                later,
                usize::MAX,
                || {
                    brokk_bifrost_rust::hierarchy::with_member_pair_limit_for_test(1, || {
                        analyzer.member_family(&member, None)
                    })
                },
            );
        assert_eq!(
            hits, 0,
            "the later file must not be read after the cap refuses an impl"
        );
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(answer.reason, Some(MemberFamilyReason::HierarchyTruncated));
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy).len(),
            1
        );
        assert!(answer.roots.is_empty());
    }

    #[test]
    #[hardwon("#13148: declaration-site navigation lost open associated-family status")]
    fn declaration_site_navigation_keeps_open_family_status() {
        use brokk_bifrost_analysis::navigation::NavigationOperation;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { type Value; generated!(); } pub struct Item; impl Contract for Item { type Value = u32; }",
        )]);
        let member = definition(&analyzer, "Contract.Value");
        let answer = brokk_bifrost_analysis::analyzer::usages::get_definition::navigation_declaration_site_targets(
            &analyzer, member, NavigationOperation::Definition);
        assert_eq!(answer.status, brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete);
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "definition_candidate_lookup_incomplete")
        );
        assert_eq!(answer.targets.len(), 1);
        assert_eq!(
            answer.targets[0].code_unit,
            definition(&analyzer, "Item.Value")
        );
    }

    /// An unavailable inventory read opens the census instead of failing the
    /// question, keeps the edges the readable files prove, and leaves the
    /// recorded store failure in place (#17938).
    #[test]
    fn unavailable_census_inventory_opens_census_and_keeps_edges() {
        use crate::analyzer::rust::test_support::{InventoryFault, with_inventory_fault};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; pub struct Last; impl Contract for Last { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let first = "impl Contract for First::fn run(&self) { ... }".to_string();
        let last = "impl Contract for Last::fn run(&self) { ... }".to_string();
        let baseline = analyzer.member_family(&member, None);
        assert!(baseline.is_proven(), "{baseline:?}");
        // The bound-impl inventory is what places `later.rs` in the plan, so
        // only the trait's own file contributes. The macro inventory failing,
        // or the unresolved-impl read failing after the bound rows read,
        // leaves every row-named file readable.
        for (kind, expected) in [
            (LookupKind::RustBoundTraitImplInventory, vec![first.clone()]),
            (
                LookupKind::RustMacroExpansionInventory,
                vec![first.clone(), last.clone()],
            ),
            (
                LookupKind::RustUnresolvedTraitImplInventory,
                vec![first.clone(), last.clone()],
            ),
        ] {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (answer, hits) = with_inventory_fault(kind, InventoryFault::Store, || {
                analyzer.member_family(&member, None)
            });
            assert!(hits > 0, "{kind:?}: the injected inventory read must run");
            assert_eq!(
                answer.outcome,
                MemberFamilyOutcome::Incomplete,
                "{kind:?}: {answer:?}"
            );
            assert_eq!(answer.reason, Some(MemberFamilyReason::HierarchyTruncated));
            assert!(answer.roots.is_empty(), "{kind:?}: {answer:?}");
            assert_eq!(
                established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
                expected,
                "{kind:?}"
            );
            assert!(
                scope.store_error().is_some(),
                "{kind:?}: the store failure must stay recorded on the read frame"
            );
            // The setup failure stays the operational provider stop it was
            // when it failed the whole question.
            assert!(
                scope.captured_read_incompleteness().iter().any(|cause| matches!(
                    cause,
                    brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustHierarchyEvidenceUnavailable
                        ),
                        ..
                    }
                )),
                "{kind:?}: {:?}",
                scope.captured_read_incompleteness()
            );
            drop(scope);
            let healthy = analyzer.member_family(&member, None);
            assert!(healthy.is_proven(), "{kind:?} must not poison: {healthy:?}");
        }
    }

    /// The macro inventory is read one spelling at a time: rows from the
    /// spellings that read survive a later spelling that is unavailable
    /// (#17938).
    #[test]
    fn partial_macro_inventory_keeps_rows_of_earlier_spellings() {
        use crate::analyzer::rust::test_support::{InventoryFault, with_inventory_faults};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        // `Op` and `MiniOp` are the trait's spellings, read in that order. Only
        // `far.rs`, which writes `MiniOp` inside a macro, is reachable through
        // the macro inventory once the bound-impl inventory is unavailable.
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/lib.rs", "pub mod ops;\npub mod far;\npub mod alias;\n"),
            (
                "src/ops.rs",
                "pub trait MiniOp { fn name(&self) -> u32; }\n\
                 pub struct Near;\n\
                 impl MiniOp for Near { fn name(&self) -> u32 { 0 } }\n",
            ),
            (
                "src/far.rs",
                "use crate::ops::MiniOp;\n\
                 pub struct Far;\n\
                 impl MiniOp for Far { fn name(&self) -> u32 { 1 } }\n\
                 other!(MiniOp);\n",
            ),
            (
                "src/alias.rs",
                "use crate::ops::MiniOp as Op;\n\
                 pub struct Aliased;\n\
                 impl Op for Aliased { fn name(&self) -> u32 { 2 } }\n",
            ),
        ]);
        let member = definition(&analyzer, "ops.MiniOp.name");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (answer, hits) = with_inventory_faults(
            &[
                (
                    LookupKind::RustBoundTraitImplInventory.into(),
                    InventoryFault::Store,
                    0,
                ),
                (
                    LookupKind::RustMacroExpansionInventory.into(),
                    InventoryFault::Store,
                    1,
                ),
            ],
            || analyzer.member_family(&member, None),
        );
        assert!(
            hits[0] > 0 && hits[1] > 1,
            "both injected reads must run, and the macro inventory must read two spellings: {hits:?}"
        );
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec![
                "impl MiniOp for Far::fn name(&self) -> u32 { ... }".to_string(),
                "impl MiniOp for Near::fn name(&self) -> u32 { ... }".to_string(),
            ]
        );
        assert!(
            scope.captured_read_incompleteness().iter().any(|cause| matches!(
                cause,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustHierarchyEvidenceUnavailable
                    ),
                    ..
                }
            )),
            "{:?}",
            scope.captured_read_incompleteness()
        );
    }

    /// Trait spellings are read per declaration site: the aliases of the sites
    /// that read survive a site that is unavailable (#17938).
    #[test]
    fn partial_trait_spellings_keep_aliases_of_readable_sites() {
        use crate::analyzer::rust::test_support::{
            FaultSite, InventoryFault, with_inventory_faults,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/lib.rs", "pub mod ops;\npub mod far;\npub mod alias;\n"),
            (
                "src/ops.rs",
                "#[cfg(unix)]\npub trait MiniOp { fn name(&self) -> u32; }\n\
                 #[cfg(not(unix))]\npub trait MiniOp { fn other(&self) -> u32; }\n",
            ),
            (
                "src/far.rs",
                "use crate::ops::MiniOp;\n\
                 pub struct Far;\n\
                 impl MiniOp for Far { fn name(&self) -> u32 { 1 } }\n\
                 other!(Op);\n",
            ),
            (
                "src/alias.rs",
                "use crate::ops::MiniOp as Op;\n\
                 pub struct Aliased;\n\
                 impl Op for Aliased { fn name(&self) -> u32 { 2 } }\n",
            ),
        ]);
        let member = definition(&analyzer, "ops.MiniOp.name");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        // A trait declared twice has two spelling sites, and its members
        // cannot be paired, so the observable is which spellings the macro
        // inventory is then asked about: `Op` comes from the first site only.
        let (answer, hits) = with_inventory_faults(
            &[
                (FaultSite::TraitSpellings, InventoryFault::Store, 1),
                (
                    LookupKind::RustMacroExpansionInventory.into(),
                    InventoryFault::Store,
                    usize::MAX,
                ),
            ],
            || analyzer.member_family(&member, None),
        );
        assert!(hits[0] > 1, "both spelling sites must be read: {hits:?}");
        assert_eq!(
            hits[1], 2,
            "the macro inventory must be asked about `MiniOp` and the alias `Op`: {hits:?}"
        );
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert!(
            scope.captured_read_incompleteness().iter().any(|cause| matches!(
                cause,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustHierarchyEvidenceUnavailable
                    ),
                    ..
                }
            )),
            "{:?}",
            scope.captured_read_incompleteness()
        );
    }

    #[test]
    fn cancelled_census_inventory_propagates_without_opening_census() {
        use crate::analyzer::rust::test_support::{InventoryFault, with_inventory_fault};
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Contract.run");
        for kind in [
            LookupKind::RustBoundTraitImplInventory,
            LookupKind::RustMacroExpansionInventory,
        ] {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (result, hits) = with_inventory_fault(kind, InventoryFault::Cancelled, || {
                brokk_bifrost_rust::hierarchy::rust_member_family_of(
                    &analyzer,
                    scope.token(),
                    &member,
                )
            });
            assert!(hits > 0, "{kind:?}: the injected inventory read must run");
            assert!(
                matches!(result, Err(RustCargoRouteError::Cancelled)),
                "{kind:?}: {result:?}"
            );
            assert!(scope.store_error().is_none());
            let answer = with_inventory_fault(kind, InventoryFault::Cancelled, || {
                analyzer.member_family(&member, None)
            })
            .0;
            assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
            assert!(answer.edges.is_empty(), "{kind:?}: {answer:?}");
        }
    }

    #[test]
    #[hardwon("#13148: an unavailable later census file discarded previously established edges")]
    fn unavailable_later_family_file_retains_established_edges() {
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; pub struct Last; impl Contract for Last { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let baseline = analyzer.member_family(&member, None);
        assert!(baseline.is_proven(), "{baseline:?}");
        assert_eq!(
            established_family_edges(&baseline, MethodFamilyRelation::ImplementedBy).len(),
            2
        );
        let unavailable = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/later.rs",
        );
        let (answer, hits) = crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts(
            unavailable,
            || analyzer.member_family(&member, None),
        );
        assert!(hits > 0, "the unavailable source path must run");
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(answer.reason, Some(MemberFamilyReason::HierarchyTruncated));
        assert!(answer.roots.is_empty());
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl Contract for First::fn run(&self) { ... }".to_string()]
        );
    }

    #[test]
    fn owner_selection_preserves_available_rows_and_replays_batch_receipt() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus,
            with_member_owner_selection_batch,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; pub struct Last; impl Contract for Last { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let run =
            || analyzer.member_owner_selections(&member, CalleeTypeShape::DynTrait, None, &site);
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_member_owner_selection_batch(&analyzer, &member, None, || {
            let before = OWNER_SELECTION_FILLS.with(|fills| fills.get());
            let (cold, cold_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, run);
            let (warm, warm_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, run);
            let after = OWNER_SELECTION_FILLS.with(|fills| fills.get());
            assert_eq!(after - before, 1, "same reader must reuse the selection");
            assert!(
                !cold_reads.keys().is_empty(),
                "a fill must record actual reads"
            );
            let as_set = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
                reads
                    .keys()
                    .into_iter()
                    .collect::<std::collections::HashSet<_>>()
            };
            assert_eq!(
                as_set(&cold_reads),
                as_set(&warm_reads),
                "the hit must replay the fill receipt"
            );
            assert_eq!(cold.inventory, warm.inventory);
            let targets = |answer: &brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelections| {
                answer.owners.iter().filter_map(|owner| owner.selected_method.clone()).collect::<Vec<_>>()
            };
            assert_eq!(targets(&cold), targets(&warm));
            assert_eq!(targets(&cold).len(), 2, "fixture must exercise both owners");
            assert!(matches!(
                cold.inventory,
                MemberOwnerInventoryStatus::Open(_)
            ));
        });
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("rust").expect("fixture selected rust");
        let question = rust_route_question_identity(
            &analyzer,
            analyzer.analyzer_store().as_ref(),
            snapshot.clone(),
        );
        let failure = UnavailableCause::Failed("selected reader refused".into());
        let stopped = read_frame::with_query_read_frame(question, || Err(failure.clone()), run);
        assert!(stopped.owners.is_empty());
        assert!(
            matches!(stopped.inventory, MemberOwnerInventoryStatus::Open(reasons)
            if reasons == [MemberOwnerInventoryReason::ReaderUnavailable(failure)])
        );
        drop(scope);
        let unavailable = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/later.rs",
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        let before = OWNER_SELECTION_FILLS.with(|fills| fills.get());
        let ((partial, repeated), hits) =
            crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts(
                unavailable,
                || with_member_owner_selection_batch(&analyzer, &member, None, || (run(), run())),
            );
        let after = OWNER_SELECTION_FILLS.with(|fills| fills.get());
        assert_eq!(
            after - before,
            2,
            "an unavailable fill must never be reused"
        );
        assert!(matches!(
            repeated.inventory,
            MemberOwnerInventoryStatus::Open(_)
        ));
        drop(scope);
        assert!(hits > 0, "the unavailable source read must run");
        assert!(
            matches!(&partial.inventory, MemberOwnerInventoryStatus::Open(reasons) if reasons.contains(&MemberOwnerInventoryReason::FactsUnavailable)),
            "{partial:?}"
        );
        assert!(
            partial.owners.iter().any(|owner| owner
                .selected_method
                .as_ref()
                .is_some_and(|unit| unit.fq_name().to_string().contains("First"))),
            "the independent owner must remain: {partial:?}"
        );
    }

    #[test]
    fn owner_selection_nests_unrelated_frame_but_refuses_selected_operation_mismatch() {
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity, selected_rust_snapshot,
        };
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } pub struct Item; impl Contract for Item { fn run(&self) {} }",
        )]);
        let (_other_fixture, other) = analyzer_with_files(&[("src/lib.rs", "pub struct Other;")]);
        let member = definition(&analyzer, "Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let run =
            || analyzer.member_owner_selections(&member, CalleeTypeShape::DynTrait, None, &site);
        let other_snapshot = other.inner.selected_workspace_snapshots()["rust"].clone();
        let other_identity =
            rust_route_question_identity(&other, other.analyzer_store().as_ref(), other_snapshot);
        let nested = read_frame::with_query_read_frame(
            other_identity,
            || panic!("unrelated frame must not be opened"),
            run,
        );
        assert_eq!(
            nested.owners.len(),
            1,
            "a distinct ordinary frame permits its own selected reader: {nested:?}"
        );
        assert!(matches!(
            nested.inventory,
            MemberOwnerInventoryStatus::Open(_)
        ));
        let cancellation = CancellationToken::new();
        let operation = match other
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        let mut identity = rust_route_question_identity(
            &other,
            other.analyzer_store().as_ref(),
            selected_rust_snapshot(&*operation.ready.inventory).expect("Rust snapshot"),
        );
        identity.selection = Some(operation.ready.inventory.fingerprint());
        identity.operation = Some(&operation as *const _ as usize);
        let stopped = read_frame::with_operation_read_frame(identity, &operation, run)
            .expect("selected operation frame");
        assert!(stopped.owners.is_empty());
        assert!(
            matches!(stopped.inventory, MemberOwnerInventoryStatus::Open(reasons)
            if reasons.contains(&MemberOwnerInventoryReason::ReaderUnavailable(UnavailableCause::MissingOperationReadFrame))),
            "a mismatched selected operation must refuse"
        );
    }

    #[test]
    fn owner_selection_batch_cancellation_stops_all_selections() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus,
            with_member_owner_selection_batch,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); fn other(&self); } pub struct Item; impl Contract for Item { fn run(&self) {} fn other(&self) {} }",
        )]);
        let first = definition(&analyzer, "Contract.run");
        let second = definition(&analyzer, "Contract.other");
        let site = SourceLocationRequest {
            file: first.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let batch = CancellationToken::new();
        with_member_owner_selection_batch(&analyzer, &first, Some(&batch), || {
            let first_answer =
                analyzer.member_owner_selections(&first, CalleeTypeShape::DynTrait, None, &site);
            assert_eq!(
                first_answer.owners.len(),
                1,
                "fixture must open the shared reader"
            );
            batch.cancel();
            for member in [&first, &second] {
                let stopped = analyzer.member_owner_selections(
                    member,
                    CalleeTypeShape::DynTrait,
                    None,
                    &site,
                );
                assert!(stopped.owners.is_empty());
                assert!(
                    matches!(stopped.inventory, MemberOwnerInventoryStatus::Open(reasons) if reasons.contains(&MemberOwnerInventoryReason::Cancelled))
                );
            }
        });
    }

    #[test]
    fn owner_selection_retries_stage_change_but_refuses_new_snapshot() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus,
            with_member_owner_selection_batch,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } pub struct Item; impl Contract for Item { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let run =
            || analyzer.member_owner_selections(&member, CalleeTypeShape::DynTrait, None, &site);
        for mode in [1, 2] {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let before = OWNER_SELECTION_FILLS.with(|fills| fills.get());
            OWNER_SELECTION_EPOCH_FAULT.with(|fault| fault.set(mode));
            let answer = with_member_owner_selection_batch(&analyzer, &member, None, run);
            let after = OWNER_SELECTION_FILLS.with(|fills| fills.get());
            assert_eq!(
                OWNER_SELECTION_EPOCH_FAULT.with(|fault| fault.get()),
                0,
                "fault must fire during a real selection fill"
            );
            if mode == 1 {
                assert_eq!(after - before, 2, "a changed stage epoch should retry once");
                assert_eq!(
                    answer.owners.len(),
                    1,
                    "the retried fill retains the owner: {answer:?}"
                );
                assert!(matches!(
                    answer.inventory,
                    MemberOwnerInventoryStatus::Open(_)
                ));
            } else {
                assert_eq!(after - before, 1, "a changed read snapshot must not retry");
                assert!(answer.owners.is_empty());
                assert!(
                    matches!(answer.inventory, MemberOwnerInventoryStatus::Open(reasons) if reasons.contains(&MemberOwnerInventoryReason::ReaderUnavailable(UnavailableCause::ValidationFailed)))
                );
            }
            drop(scope);
        }
    }

    #[test]
    #[hardwon("#13148: inherited defaults charged the same declaration backing for every owner")]
    fn owner_selection_shared_default_is_charged_once() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerRows, MemberOwnerSelectionReason,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let mut source = "pub trait Contract { fn run(&self) {} }".to_string();
        for i in 0..48 {
            source.push_str(&format!(
                "pub struct Item{i}; impl Contract for Item{i} {{}}"
            ));
        }
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", &source)]);
        let member = definition(&analyzer, "Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let answer =
            analyzer.member_owner_selections(&member, CalleeTypeShape::DynTrait, None, &site);
        assert_eq!(
            answer.owners.len(),
            48,
            "fixture must enumerate every impl: {answer:?}"
        );
        assert!(
            answer
                .owners
                .iter()
                .all(|owner| owner.reason == MemberOwnerSelectionReason::Default)
        );
        let selected = answer.owners.to_vec();
        let method = selected[0]
            .selected_method
            .as_ref()
            .expect("default method");
        let expected = method.allocated_bytes() - std::mem::size_of_val(method);
        let mut without_method = selected.clone();
        for owner in &mut without_method {
            owner.selected_method = None;
        }
        let with_budget = RetentionBudget::for_test_capacity(10_000_000);
        let without_budget = RetentionBudget::for_test_capacity(10_000_000);
        let _with = MemberOwnerRows::new(selected, &with_budget);
        let _without = MemberOwnerRows::new(without_method, &without_budget);
        assert_eq!(
            with_budget.accounted_bytes() - without_budget.accounted_bytes(),
            expected as u64,
            "the shared default backing must be charged once, while each row's handle is inline"
        );
    }

    #[test]
    #[hardwon("#13148: unavailable nominal Self facts discarded an established impl owner")]
    fn owner_selection_retains_owner_when_self_facts_unavailable() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberOwnerInventoryReason, MemberOwnerInventoryStatus, MemberOwnerSelectionReason,
            MemberOwnerUnknownReason,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod item; pub trait Contract { fn run(&self); } impl Contract for item::Item { fn run(&self) {} }",
            ),
            ("src/item.rs", "pub struct Item;"),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/item.rs",
        );
        let mut found = false;
        for skip in 0..20 {
            let (answer, hits) =
                crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts_after(
                    file.clone(),
                    skip,
                    || {
                        analyzer.member_owner_selections(
                            &member,
                            CalleeTypeShape::DynTrait,
                            None,
                            &site,
                        )
                    },
                );
            if hits > skip
                && answer.owners.len() == 1
                && answer.owners[0].reason
                    == MemberOwnerSelectionReason::Unknown(MemberOwnerUnknownReason::UnresolvedSelf)
            {
                assert!(answer.owners[0].resolved_self.is_none());
                assert!(answer.owners[0].selected_method.is_none());
                assert!(
                    matches!(
                        answer.inventory,
                        MemberOwnerInventoryStatus::Open(reasons)
                            if reasons.contains(&MemberOwnerInventoryReason::FactsUnavailable)
                    ),
                    "the unavailable Self read must reach the inventory outcome"
                );
                found = true;
                break;
            }
        }
        assert!(
            found,
            "Self-facts failure must retain the bound impl and open its inventory"
        );
    }

    #[test]
    fn narrow_owner_selection_preserves_memo_under_budget_pressure() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            ResolvedMemberSelf, with_member_owner_selection_batch,
        };
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        let mut source = "pub trait Contract { fn run(&self); }".to_string();
        for i in 0..128 {
            source.push_str(&format!(
                "pub struct Item{i}; impl Contract for Item{i} {{ fn run(&self) {{}} }}"
            ));
        }
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", &source)]);
        let member = definition(&analyzer, "Contract.run");
        let chosen = ResolvedMemberSelf {
            declaration: definition(&analyzer, "Item0"),
            substitution: Vec::new(),
        };
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_member_owner_selection_batch(&analyzer, &member, None, || {
            let all =
                analyzer.member_owner_selections(&member, CalleeTypeShape::DynTrait, None, &site);
            assert_eq!(
                all.owners.len(),
                128,
                "fixture must enumerate all owners: {all:?}"
            );
            let full: usize = all
                .owners
                .iter()
                .map(|owner| std::mem::size_of_val(owner) + owner.allocated_bytes())
                .sum();
            let single = all
                .owners
                .iter()
                .find(|owner| owner.resolved_self.as_ref() == Some(&chosen))
                .unwrap();
            let headroom = (single.allocated_bytes() + std::mem::size_of_val(single)) * 4 + 8192;
            assert!(full > headroom, "test needs a wide enough inventory");
            drop(all);
            let memo = analyzer
                .inner
                .active_query_request_memo::<OwnerSelectionMemo>()
                .expect("active request memo");
            analyzer._retention_budget.run_pending_tasks();
            assert_eq!(
                memo.stats().entries,
                1,
                "the raw selection must be resident"
            );
            let budget = &analyzer._retention_budget;
            let free = budget
                .capacity_bytes()
                .saturating_sub(budget.snapshot().occupied_bytes);
            assert!(free > headroom as u64);
            let pressure =
                AllocationCharge::acquire_required(budget, (free - headroom as u64) as usize);
            budget.run_pending_tasks();
            assert_eq!(
                memo.stats().entries,
                1,
                "pressure setup must not evict the memo"
            );
            let fills = OWNER_SELECTION_FILLS.with(|count| count.get());
            let selected = analyzer.member_owner_selections(
                &member,
                CalleeTypeShape::Nominal,
                Some(&chosen),
                &site,
            );
            assert_eq!(selected.owners.len(), 1, "exact Self must select one owner");
            let after_first = budget.accounted_bytes();
            let second_live = analyzer.member_owner_selections(
                &member,
                CalleeTypeShape::Nominal,
                Some(&chosen),
                &site,
            );
            let after_second = budget.accounted_bytes();
            assert_eq!(second_live.owners.len(), 1);
            let added = after_second - after_first;
            let expected = 2 * std::mem::size_of::<usize>()
                + std::mem::size_of::<brokk_bifrost_core::retention_budget::Accounted<Vec<brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelection>>>()
                + std::mem::size_of::<brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerSelection>()
                + second_live.inventory_retain_bytes();
            let control_budget =
                brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024);
            let control = AllocationCharge::acquire_required_with_control(&control_budget, 0);
            assert_eq!(
                added,
                expected as u64 + control.bytes(),
                "a second live narrow result must charge only its row, container and inventory receipt"
            );
            drop(second_live);
            drop(selected);
            budget.run_pending_tasks();
            assert_eq!(
                memo.stats().entries,
                1,
                "filtering must not evict its source memo"
            );
            let again = analyzer.member_owner_selections(
                &member,
                CalleeTypeShape::Nominal,
                Some(&chosen),
                &site,
            );
            assert_eq!(again.owners.len(), 1);
            assert_eq!(
                OWNER_SELECTION_FILLS.with(|count| count.get()),
                fills,
                "both queries must reuse the owner selection"
            );
            drop(pressure);
        });
        drop(scope);
    }

    #[test]
    #[hardwon("#13148: an unavailable queried member file produced a proven empty family")]
    fn unavailable_queried_family_file_is_incomplete() {
        let (fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Contract.run");
        let baseline = analyzer.member_family(&member, None);
        assert!(baseline.is_proven(), "{baseline:?}");
        assert_eq!(baseline.edges.len(), 1);
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/lib.rs",
        );
        let mut found = false;
        for skip in 0..20 {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (result, hits) =
                crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts_after(
                    file.clone(),
                    skip,
                    || {
                        brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                            &analyzer,
                            scope.token(),
                            &member,
                            &|| true,
                        )
                    },
                );
            if matches!(
                result,
                Ok(RustMemberFamily::NotEnumerable {
                    reason: MemberFamilyReason::HierarchyTruncated,
                    ..
                })
            ) {
                assert!(hits > skip, "the selected unavailable source read must run");
                let (answer, _) =
                    crate::analyzer::rust::test_support::with_unavailable_hierarchy_facts_after(
                        file.clone(),
                        skip,
                        || analyzer.member_family(&member, None),
                    );
                assert_eq!(
                    answer.outcome,
                    MemberFamilyOutcome::Incomplete,
                    "skip={skip}: {answer:?}"
                );
                assert_eq!(answer.reason, Some(MemberFamilyReason::HierarchyTruncated));
                found = true;
                break;
            }
        }
        assert!(
            found,
            "a failure during the queried member's census must remain incomplete"
        );
    }

    #[test]
    #[hardwon("#13148: unavailable later macro decisions discarded known family edges")]
    fn unavailable_macro_decisions_retain_family_edges() {
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod later; pub trait Contract { fn run(&self); } pub struct First; impl Contract for First { fn run(&self) {} }",
            ),
            (
                "src/later.rs",
                "use crate::Contract; unknown_macro!(Contract); pub struct Last; impl Contract for Last { fn run(&self) {} }",
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        let baseline = analyzer.member_family(&member, None);
        assert_eq!(
            established_family_edges(&baseline, MethodFamilyRelation::ImplementedBy).len(),
            2
        );
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            fixture.project_root(),
            "src/later.rs",
        );
        let (answer, hits) =
            crate::analyzer::rust::test_support::with_unavailable_macro_decisions(file, || {
                analyzer.member_family(&member, None)
            });
        assert!(hits > 0, "the unavailable macro decision path must run");
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec![
                "impl Contract for First::fn run(&self) { ... }".to_string(),
                "impl Contract for Last::fn run(&self) { ... }".to_string()
            ]
        );
    }

    #[test]
    #[hardwon("#13148: fallback family census ignored cancellation after owner resolution failed")]
    fn fallback_family_census_checks_cancellation() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub fn free() {} pub struct Item; impl missing::Contract for Item { fn run(&self) {} }",
        )]);
        let members = [
            member_in_impl(&analyzer, "Item.run", "impl missing::Contract for Item"),
            definition(&analyzer, "free"),
        ];
        for (index, member) in members.into_iter().enumerate() {
            let scope = AnalyzerQueryScope::new(&analyzer);
            // Resolve and cache the owner before counting the fallback walk. A cold
            // read can make more cancellation checks than the following warm read.
            let warm = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                &analyzer,
                scope.token(),
                &member,
                &|| true,
            );
            assert!(warm.is_ok(), "{warm:?}");
            let checks = std::cell::Cell::new(0usize);
            let complete = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                &analyzer,
                scope.token(),
                &member,
                &|| {
                    checks.set(checks.get() + 1);
                    true
                },
            );
            assert!(complete.is_ok(), "{complete:?}");
            if index == 1 {
                assert!(matches!(
                    complete,
                    Ok(brokk_bifrost_rust::hierarchy::RustMemberFamily::NotTracked)
                ));
            }
            let total = checks.get();
            assert!(total > 3, "fallback must check beyond entry");
            let cutoff = total - 1;
            checks.set(0);
            let stopped = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                &analyzer,
                scope.token(),
                &member,
                &|| {
                    checks.set(checks.get() + 1);
                    checks.get() < cutoff
                },
            );
            assert!(
                checks.get() >= cutoff,
                "cancellation cutoff was not reached"
            );
            assert!(
                matches!(stopped, Err(RustCargoRouteError::Cancelled)),
                "{stopped:?}"
            );
            assert!(scope.store_error().is_none());
        }
    }

    #[test]
    fn a_direct_macro_in_a_primary_trait_makes_members_unenumerable() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Contract {
    fn known(&self);
    generated!();
}

pub struct Item;

impl Contract for Item {
    fn known(&self) {}
}
"#,
        )]);

        let known = definition(&analyzer, "Contract.known");
        let answer = analyzer.member_family(&known, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "a direct trait-body macro can add unknown members: {:?}",
            answer.reason
        );
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl Contract for Item::fn known(&self) { ... }".to_string()]
        );
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon("30fd8a5b0c4e: a trait method resolves to its impl methods in other files")]
    fn a_trait_method_resolves_to_its_impl_methods_in_other_files() {
        let (_fixture, analyzer) = cross_file_workspace();
        let greet = definition(&analyzer, "contracts.Greeter.greet");

        assert_eq!(
            family_edges(&analyzer, &greet, MethodFamilyRelation::ImplementedBy),
            vec![
                "impl Greeter for Person::fn greet(&self) -> String { ... }".to_string(),
                "impl Greeter for Robot::fn greet(&self) -> String { ... }".to_string(),
            ],
            "a trait method's implementors are the members of every resolved \
             impl of that trait, in whatever file the impl was written"
        );
    }
    #[test]
    #[hardwon("30fd8a5b0c4e: an inherent method of the same name is not an implementor")]
    fn an_inherent_method_of_the_same_name_is_not_an_implementor() {
        let (_fixture, analyzer) = cross_file_workspace();
        let inherent = member_in_impl(&analyzer, "person.Person.greet", "impl Person::");

        let answer = analyzer.member_family(&inherent, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::NoFamily,
            "an inherent method joins no trait family: Rust dispatches it \
             statically, so the complete answer is that it has none"
        );
        assert!(answer.edges.is_empty());

        let greet = definition(&analyzer, "contracts.Greeter.greet");
        let implementors = family_edges(&analyzer, &greet, MethodFamilyRelation::ImplementedBy);
        assert!(
            !implementors
                .iter()
                .any(|edge| edge.contains("impl Person::")),
            "the inherent method must not appear among the trait's \
             implementors, got: {implementors:?}"
        );
    }
    #[test]
    #[hardwon("30fd8a5b0c4e: an impl member states the trait method it implements")]
    fn an_impl_member_states_the_trait_method_it_implements() {
        let (_fixture, analyzer) = cross_file_workspace();
        let member = member_in_impl(&analyzer, "robot.Robot.greet", "impl Shouter for Robot::");

        let answer = analyzer.member_family(&member, None);
        assert!(answer.is_proven(), "{:?}", answer.reason);
        let forward: Vec<String> = answer
            .edges
            .iter()
            .filter(|edge| edge.relation == MethodFamilyRelation::Implements)
            .map(|edge| format!("{} in {}", edge.target.fq_name(), edge.owner.fq_name()))
            .collect();
        assert_eq!(
            forward,
            vec!["contracts.Shouter.greet in contracts.Shouter".to_string()],
            "the forward edge is the trait method the impl block answers, and \
             it is the same pair the inverse direction was indexed from"
        );
    }
    #[test]
    fn canonical_primary_impls_keep_reference_wrapped_type_parameters_incomplete() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); }
struct T;
impl<'a, T> Contract for &'a T { fn run(&self) {} }
"#,
        )]);
        assert!(
            analyzer
                .get_direct_ancestors(&definition(&analyzer, "T"))
                .definite()
                .is_empty()
        );
        let answer = analyzer.member_family(&definition(&analyzer, "Contract.run"), None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
        assert!(answer.edges.is_empty());
    }
    #[test]
    fn canonical_primary_impls_keep_generic_associated_targets_unresolved() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); }
mod T { pub struct Assoc; }
impl<T> Contract for T::Assoc { fn run(&self) {} }
"#,
        )]);
        assert!(
            analyzer
                .get_direct_ancestors(&definition(&analyzer, "T.Assoc"))
                .definite()
                .is_empty()
        );
        let answer = analyzer.member_family(&definition(&analyzer, "Contract.run"), None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
        assert!(answer.edges.is_empty());
    }
    #[test]
    fn canonical_primary_impls_preserve_ambiguous_member_source_links() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self); }
struct Item;
#[cfg(feature = "first")]
impl Contract for Item { fn run(&self) {} }
#[cfg(not(feature = "first"))]
impl Contract for Item { fn run(&self) {} }
"#,
        )]);
        assert_eq!(
            analyzer
                .get_direct_ancestors(&definition(&analyzer, "Item"))
                .definite(),
            vec![definition(&analyzer, "Contract")]
        );
        for name in ["Contract.run", "Item.run"] {
            let answer = analyzer.member_family(&definition(&analyzer, name), None);
            assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete, "{name}");
            assert!(answer.edges.is_empty());
        }
    }
    #[test]
    fn canonical_primary_impls_keep_malformed_member_evidence_incomplete() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
trait Contract { fn run(&self, value: i32); fn other(&self); }
struct Item;
impl Contract for Item {
    fn run(&self, value: ) {}
    fn other(&self) {}
}
"#,
        )]);
        assert_eq!(
            analyzer
                .get_direct_ancestors(&definition(&analyzer, "Item"))
                .definite(),
            vec![definition(&analyzer, "Contract")],
            "the malformed body does not erase the structurally valid head"
        );
        for name in ["Contract.run", "Item.run", "Item.other"] {
            let answer = analyzer.member_family(&definition(&analyzer, name), None);
            assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete, "{name}");
            assert!(answer.edges.is_empty());
        }
    }
    #[test]
    #[hardwon("30fd8a5b0c4e: a trait with a blanket impl answers unproven")]
    fn a_trait_with_a_blanket_impl_answers_unproven() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Marker {
    fn mark(&self) -> u32;
}

pub trait Counted {
    fn count(&self) -> u32;
}

pub struct Thing;

impl<T: Clone> Marker for T {
    fn mark(&self) -> u32 {
        0
    }
}

impl Counted for Thing {
    fn count(&self) -> u32 {
        1
    }
}
"#,
        )]);

        let mark = definition(&analyzer, "Marker.mark");
        let answer = analyzer.member_family(&mark, None);
        assert!(
            !answer.is_proven(),
            "a blanket impl covers types no workspace scan enumerates, so the \
             trait's implementor set cannot be stated"
        );
        assert!(answer.edges.is_empty());

        let count = definition(&analyzer, "Counted.count");
        assert_eq!(
            family_edges(&analyzer, &count, MethodFamilyRelation::ImplementedBy),
            vec!["impl Counted for Thing::fn count(&self) -> u32 { ... }".to_string()],
            "the blanket impl makes its own trait unenumerable, not every trait \
             in the workspace"
        );
    }
    #[test]
    fn canonical_macro_hierarchy_keeps_raw_direct_item_admission() {
        for invocation in ["generate!", "qualified::generate!", "println!"] {
            let source = format!(
                "trait Contract {{ fn run(&self); }} struct Item;\n\
                 {invocation} {{ impl Contract for Item {{ fn run(&self) {{}} }} }}"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", &source)]);
            let method = definition(&analyzer, "Contract.run");
            let answer = analyzer.member_family(&method, None);
            assert_eq!(
                answer.outcome,
                MemberFamilyOutcome::Incomplete,
                "{invocation}: {answer:?}"
            );
            assert!(
                answer.edges.is_empty(),
                "raw macro impls are uncertainty only"
            );
            assert!(
                analyzer
                    .direct_ancestors(&definition(&analyzer, "Item"))
                    .unwrap()
                    .is_empty()
            );
        }
    }
    #[test]
    fn canonical_macro_hierarchy_does_not_promote_other_positions_or_nested_replays() {
        for (source, proven) in [
            (
                "trait Contract { fn run(&self); } struct Item;\n\
                 generate!(impl Contract for Item { fn run(&self) {} });",
                false,
            ),
            (
                "trait Contract { fn run(&self); } struct Item;\n\
                 fn local() { generate! { impl Contract for Item { fn run(&self) {} } } }",
                true,
            ),
            (
                "trait Contract { fn run(&self); } struct Item;\n\
                 outer! { inner! { impl Contract for Item { fn run(&self) {} } } }",
                false,
            ),
        ] {
            let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
            let method = definition(&analyzer, "Contract.run");
            let answer = analyzer.member_family(&method, None);
            assert_eq!(answer.is_proven(), proven, "{source}: {answer:?}");
            assert!(answer.edges.is_empty());
        }
    }
    #[test]
    #[hardwon("22d50c49f717: a statement position item macro beside an impl answers unproven")]
    fn a_statement_position_item_macro_beside_an_impl_answers_unproven() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/lib.rs", "#[macro_use]\npub mod ops;\npub mod math;\n"),
            (
                "src/ops.rs",
                r#"
pub trait MiniOp {
    fn name(&self) -> u32;
}

macro_rules! mini_op {
    ($op:ident) => {
        pub struct $op;
        impl $crate::ops::MiniOp for $op {
            fn name(&self) -> u32 {
                0
            }
        }
    };
}
"#,
            ),
            (
                "src/math.rs",
                r#"
use crate::ops::MiniOp;

pub struct Real;

impl MiniOp for Real {
    fn name(&self) -> u32 {
        1
    }
}

mini_op!(Abs);
"#,
            ),
        ]);

        let name = definition(&analyzer, "ops.MiniOp.name");
        let answer = analyzer.member_family(&name, None);
        assert!(!answer.is_proven(), "{answer:?}");
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl MiniOp for Real::fn name(&self) -> u32 { ... }".to_string()]
        );
        let member = member_in_impl(&analyzer, "math.Real.name", "impl MiniOp for Real");
        assert!(!analyzer.member_family(&member, None).is_proven());
    }
    #[test]
    #[hardwon("22d50c49f717: a macro invoked where the trait is never named answers unproven")]
    fn a_macro_invoked_where_the_trait_is_never_named_answers_unproven() {
        for invocation in ["crate::mini_op!(Abs);", "crate::mini_op! { Abs }"] {
            let (_fixture, analyzer) = analyzer_with_files(&[
                ("src/lib.rs", "pub mod ops;\npub mod generated;\n"),
                (
                    "src/ops.rs",
                    r#"
pub trait MiniOp {
    fn name(&self) -> u32;
}

#[macro_export]
macro_rules! mini_op {
    ($op:ident) => {
        pub struct $op;
        impl $crate::ops::MiniOp for $op {
            fn name(&self) -> u32 {
                0
            }
        }
    };
}
"#,
                ),
                ("src/generated.rs", invocation),
            ]);
            let name = definition(&analyzer, "ops.MiniOp.name");
            let answer = analyzer.member_family(&name, None);
            assert!(!answer.is_proven(), "{invocation}: {answer:?}");
            assert!(answer.edges.is_empty());
        }
    }
    #[test]
    #[hardwon("22d50c49f717: only an item macro whose input names the trait counts")]
    fn only_an_item_macro_whose_input_names_the_trait_counts() {
        for (item_macro, proven) in [
            ("other!(pub struct Unrelated;);", true),
            ("other!(pub struct Unrelated; MiniOp);", false),
        ] {
            let math = format!(
                "use crate::ops::MiniOp;\n\
                 pub struct Real;\n\
                 impl MiniOp for Real {{ fn name(&self) -> u32 {{ 1 }} }}\n\
                 pub fn size() -> usize {{ std::convert::identity(format!(\"{{}}\", 1).len()) + \
                 vec![0usize; std::mem::size_of::<&dyn MiniOp>()].len() }}\n\
                 {item_macro}\n"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[
                ("src/lib.rs", "pub mod ops;\npub mod math;\n"),
                (
                    "src/ops.rs",
                    "pub trait MiniOp {\n    fn name(&self) -> u32;\n}\n",
                ),
                ("src/math.rs", &math),
            ]);
            let name = definition(&analyzer, "ops.MiniOp.name");
            let answer = analyzer.member_family(&name, None);
            assert_eq!(answer.is_proven(), proven, "{item_macro}: {answer:?}");
        }
    }
    #[test]
    #[hardwon("22d50c49f717: an invoking file counts only invocations that could be the macro")]
    fn an_invoking_file_counts_only_invocations_that_could_be_the_macro() {
        for (other, proven) in [("other!(Abs);", true), ("crate::other!(Abs);", false)] {
            let tool = format!("pub fn mini_op() {{}}\n{other}\n");
            let (_fixture, analyzer) = analyzer_with_files(&[
                ("src/lib.rs", "pub mod ops;\npub mod math;\npub mod tool;\n"),
                (
                    "src/ops.rs",
                    r#"
pub trait MiniOp {
    fn name(&self) -> u32;
}

#[macro_export]
macro_rules! mini_op {
    ($op:ident) => {
        impl $crate::ops::MiniOp for $op {
            fn name(&self) -> u32 {
                0
            }
        }
    };
}
"#,
                ),
                (
                    "src/math.rs",
                    "use crate::ops::MiniOp;\n\
                     pub struct Real;\n\
                     impl MiniOp for Real { fn name(&self) -> u32 { 1 } }\n",
                ),
                ("src/tool.rs", &tool),
            ]);
            let name = definition(&analyzer, "ops.MiniOp.name");
            let answer = analyzer.member_family(&name, None);
            assert_eq!(answer.is_proven(), proven, "{other}: {answer:?}");
        }
    }
    #[test]
    #[hardwon("04d101bf5cef: a statement position passthrough under an inactive cfg adds no impl")]
    fn a_statement_position_passthrough_under_an_inactive_cfg_adds_no_impl() {
        for (decoration, proven) in [("any()", true), ("all()", false)] {
            let lib = format!(
                "macro_rules! keep {{ ($($item:item)*) => {{ $( #[cfg({decoration})] $item )* }}; }}\n\
                 pub mod ops;\npub mod math;\n"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"keep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("src/lib.rs", &lib),
                (
                    "src/ops.rs",
                    "pub trait MiniOp {\n    fn name(&self) -> u32;\n}\n",
                ),
                (
                    "src/math.rs",
                    "use crate::ops::MiniOp;\n\
                     pub struct Real;\n\
                     impl MiniOp for Real { fn name(&self) -> u32 { 1 } }\n\
                     pub struct Other;\n\
                     keep!(impl MiniOp for Other { fn name(&self) -> u32 { 2 } });\n",
                ),
            ]);
            let name = definition(&analyzer, "keep.ops.MiniOp.name");
            let answer = analyzer.member_family(&name, None);
            assert_eq!(answer.is_proven(), proven, "cfg({decoration}): {answer:?}");
            if proven {
                assert_eq!(
                    family_edges(&analyzer, &name, MethodFamilyRelation::ImplementedBy),
                    vec!["impl MiniOp for Real::fn name(&self) -> u32 { ... }".to_string()],
                );
            }
        }
    }
    #[test]
    #[hardwon("22d50c49f717: a statement position passthrough adds nothing beyond its arguments")]
    fn a_statement_position_passthrough_adds_nothing_beyond_its_arguments() {
        for (arguments, proven) in [
            (
                "pub struct Other; pub fn other() -> Option<&'static dyn MiniOp> { None }",
                true,
            ),
            (
                "pub struct Other; impl MiniOp for Other { fn name(&self) -> u32 { 2 } }",
                false,
            ),
        ] {
            let math = format!(
                "use crate::ops::MiniOp;\n\
                 pub struct Real;\n\
                 impl MiniOp for Real {{ fn name(&self) -> u32 {{ 1 }} }}\n\
                 keep!({arguments});\n"
            );
            // A manifest, so that `math.rs` is placed only as the module the
            // macro is visible in and not also as a crate root of its own.
            let (_fixture, analyzer) = analyzer_with_files(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"keep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "macro_rules! keep { ($($item:item)*) => { $($item)* }; }\n\
                     pub mod ops;\npub mod math;\n",
                ),
                (
                    "src/ops.rs",
                    "pub trait MiniOp {\n    fn name(&self) -> u32;\n}\n",
                ),
                ("src/math.rs", &math),
            ]);
            let name = definition(&analyzer, "keep.ops.MiniOp.name");
            let answer = analyzer.member_family(&name, None);
            assert_eq!(answer.is_proven(), proven, "{arguments}: {answer:?}");
            if proven {
                assert_eq!(
                    family_edges(&analyzer, &name, MethodFamilyRelation::ImplementedBy),
                    vec!["impl MiniOp for Real::fn name(&self) -> u32 { ... }".to_string()],
                );
            } else {
                assert_eq!(
                    established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
                    vec!["impl MiniOp for Real::fn name(&self) -> u32 { ... }".to_string()]
                );
            }
        }
    }
    #[test]
    fn canonical_macro_hierarchy_retains_primary_import_scope() {
        // `generate!` expands to its arguments and nothing else, so its
        // replayed interior is all it adds, and only where that interior's
        // impl resolves decides which trait loses enumerability.
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/a.rs", "pub trait Contract { fn run(&self); }"),
            ("src/b.rs", "pub trait Contract { fn run(&self); }"),
            (
                "src/lib.rs",
                "macro_rules! generate { ($($item:item)*) => { $($item)* }; }\n\
                 mod a; mod b; use crate::a::Contract; struct Item;\n\
                 generate! { use crate::b::Contract; impl Contract for Item { fn run(&self) {} } }",
            ),
        ]);
        let primary = analyzer.member_family(&definition(&analyzer, "a.Contract.run"), None);
        let embedded = analyzer.member_family(&definition(&analyzer, "b.Contract.run"), None);
        assert_eq!(
            primary.outcome,
            MemberFamilyOutcome::Incomplete,
            "{primary:?}"
        );
        assert!(embedded.is_proven(), "{embedded:?}");
    }
    #[test]
    fn canonical_macro_hierarchy_does_not_reopen_source_in_frozen_query() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item;\n\
             impl Contract for Item { fn run(&self) {} }\n\
             generate! { impl Contract for Other { fn run(&self) {} } }",
        )]);
        let trait_unit = definition(&analyzer, "Contract");
        let target = definition(&analyzer, "Item");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(analyzer.declarations(target.source()).contains(&target));
        std::fs::remove_file(target.source().abs_path()).unwrap();
        let files: Vec<_> = analyzer.get_analyzed_files().into_iter().collect();
        let index = brokk_bifrost_rust::hierarchy::RustHierarchyIndex::read_over(
            &analyzer,
            scope.token(),
            &files,
        )
        .unwrap();
        assert_eq!(index.direct_ancestors.get(&target), Some(&vec![trait_unit]));
        assert!(scope.store_error().is_none());
    }
    #[test]
    #[hardwon("30fd8a5b0c4e: a trait impl inside a macro makes that trait unproven")]
    fn a_trait_impl_inside_a_macro_makes_that_trait_unproven() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Marker {
    fn mark(&self) -> u32;
}

pub struct Thing;

impl Marker for Thing {
    fn mark(&self) -> u32 {
        1
    }
}

generate! {
    pub struct Other;

    impl Marker for Other {
        fn mark(&self) -> u32 {
            2
        }
    }
}
"#,
        )]);

        let mark = definition(&analyzer, "Marker.mark");
        let answer = analyzer.member_family(&mark, None);
        assert!(
            !answer.is_proven(),
            "the declaration walk indexes items inside a macro token tree, so a \
             trait implemented there has an implementor this pass cannot read; \
             the family must not claim to be exhaustive"
        );
    }
    #[test]
    #[hardwon("#13148: recovered trait signatures were retained as proven family edges")]
    fn a_malformed_trait_sibling_makes_a_known_method_unenumerable() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Contract {
    fn known(&self);
    fn malformed(&self, value: );
}

pub struct Item;

impl Contract for Item {
    fn known(&self) {}
    fn malformed(&self, value: i32) {}
}
"#,
        )]);

        let known = definition(&analyzer, "Contract.known");
        let answer = analyzer.member_family(&known, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "a malformed sibling means the known method's trait table is not complete: {:?}",
            answer.reason
        );
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl Contract for Item::fn known(&self) { ... }".to_string()]
        );
        let malformed_impl = member_in_impl(&analyzer, "Item.malformed", "impl Contract for Item");
        let malformed = analyzer.member_family(&malformed_impl, None);
        assert_eq!(
            malformed.outcome,
            MemberFamilyOutcome::Incomplete,
            "{malformed:?}"
        );
        assert!(
            established_family_edges(&malformed, MethodFamilyRelation::Implements).is_empty(),
            "recovered trait signatures must not establish an edge: {malformed:?}"
        );
    }
    #[test]
    #[hardwon("#13148: conflicting Rust member declarations were retained as proven family edges")]
    fn conflicting_trait_or_impl_members_are_not_retained() {
        for source in [
            "trait Contract { fn run(&self); fn run(&self, x: i32); fn known(&self); } struct Item; impl Contract for Item { fn run(&self) {} fn known(&self) {} }",
            "trait Contract { fn run(&self); fn known(&self); } struct Item; impl Contract for Item { fn run(&self) {} fn run(&self, x: i32) {} fn known(&self) {} }",
        ] {
            let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
            let run = definition(&analyzer, "Contract.run");
            let answer = analyzer.member_family(&run, None);
            assert_eq!(
                answer.outcome,
                MemberFamilyOutcome::Incomplete,
                "{answer:?}"
            );
            assert!(
                established_family_edges(&answer, MethodFamilyRelation::ImplementedBy).is_empty(),
                "{answer:?}"
            );
            let known = definition(&analyzer, "Contract.known");
            let known_answer = analyzer.member_family(&known, None);
            assert_eq!(
                known_answer.outcome,
                MemberFamilyOutcome::Incomplete,
                "{known_answer:?}"
            );
            assert_eq!(
                established_family_edges(&known_answer, MethodFamilyRelation::ImplementedBy).len(),
                1
            );
        }
    }

    #[test]
    fn an_embedded_trait_is_not_promoted_into_the_primary_method_table() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Primary {
    fn known(&self);
}

pub struct Item;

impl Primary for Item {
    fn known(&self) {}
}

wrap! {
    pub trait Embedded {
        fn hidden(&self);
    }
}
"#,
        )]);

        let file = analyzer.get_analyzed_files().into_iter().next().unwrap();
        let hidden = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "hidden")
            .expect("embedded trait method remains a source declaration");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(matches!(
            brokk_bifrost_rust::hierarchy::rust_member_family_of(&analyzer, scope.token(), &hidden)
                .expect("published fixture hierarchy"),
            brokk_bifrost_rust::hierarchy::RustMemberFamily::NotTracked
        ));
    }
    #[test]
    fn alternative_trait_declarations_do_not_certify_a_combined_method_table() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
#[cfg(feature = "one")]
pub trait Contract { fn known(&self); }
#[cfg(not(feature = "one"))]
pub trait Contract { fn known(&self); fn other(&self); }
pub struct Item;
impl Contract for Item { fn known(&self) {} }
"#,
        )]);
        let known = definition(&analyzer, "Contract.known");
        let answer = analyzer.member_family(&known, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "distinct source alternatives must not become one proven table: {:?}",
            answer.reason
        );
        assert!(answer.edges.is_empty());
        let implementation = member_in_impl(&analyzer, "Item.known", "impl Contract for Item::");
        let answer = analyzer.member_family(&implementation, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "the corresponding impl member also has an uncertain family: {:?}",
            answer.reason
        );
        assert!(answer.edges.is_empty());
    }
    #[test]
    fn an_impl_named_through_a_reexporting_glob_is_taken_from_its_row() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod ops;\npub mod internal {\n    pub use crate::ops::*;\n}\npub mod gather;\n",
            ),
            (
                "src/ops.rs",
                "pub trait Op {\n    fn name(&self) -> u32;\n}\n",
            ),
            (
                "src/gather.rs",
                r#"
use crate::internal::*;

pub struct Gather;

impl Op for Gather {
    fn name(&self) -> u32 {
        1
    }
}
"#,
            ),
        ]);
        let name = definition(&analyzer, "ops.Op.name");
        assert_eq!(
            family_edges(&analyzer, &name, MethodFamilyRelation::ImplementedBy),
            vec!["impl Op for Gather::fn name(&self) -> u32 { ... }".to_string()],
        );
        let member = member_in_impl(&analyzer, "gather.Gather.name", "impl Op for Gather");
        let answer = analyzer.member_family(&member, None);
        assert!(
            answer.is_proven(),
            "{:?} ({:?})",
            answer.outcome,
            answer.reason
        );
        let implements: Vec<_> = answer
            .edges
            .iter()
            .filter(|edge| edge.relation == MethodFamilyRelation::Implements)
            .map(|edge| edge.target.fq_name().to_string())
            .collect();
        assert_eq!(implements, ["ops.Op.name"]);
    }
    #[test]
    fn a_trait_implemented_under_a_renamed_import_keeps_that_implementor() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod contracts;\npub mod person;\npub mod robot;\n",
            ),
            ("src/contracts.rs", CONTRACTS),
            (
                "src/person.rs",
                r#"
use crate::contracts::Greeter as Hello;
use crate::contracts::Shouter;

pub struct Person;

impl Hello for Person {
    fn greet(&self) -> String {
        String::from("person")
    }
}

impl Shouter for Person {
    fn greet(&self) -> String {
        String::from("loud")
    }
}
"#,
            ),
            (
                "src/robot.rs",
                r#"
use crate::contracts::Greeter;

pub struct Robot;

impl Greeter for Robot {
    fn greet(&self) -> String {
        String::from("robot")
    }
}
"#,
            ),
        ]);
        let greet = definition(&analyzer, "contracts.Greeter.greet");
        assert_eq!(
            family_edges(&analyzer, &greet, MethodFamilyRelation::ImplementedBy),
            vec![
                "impl Greeter for Robot::fn greet(&self) -> String { ... }".to_string(),
                "impl Hello for Person::fn greet(&self) -> String { ... }".to_string(),
            ],
        );
    }
    #[test]
    fn an_impl_outside_the_self_types_module_has_the_traits_family() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            ("src/lib.rs", "pub mod contracts;\npub mod ruby;\n"),
            (
                "src/contracts.rs",
                "pub trait Source {\n    fn all_files(&self) -> u32;\n    fn other(&self) -> u32;\n}\n",
            ),
            (
                "src/ruby/mod.rs",
                "mod imports;\npub struct RubyAnalyzer;\n",
            ),
            (
                "src/ruby/imports.rs",
                r#"
use super::*;

impl crate::contracts::Source for RubyAnalyzer {
    fn all_files(&self) -> u32 {
        1
    }
    fn other(&self) -> u32 {
        2
    }
}
"#,
            ),
        ]);
        let imports = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path().ends_with("imports.rs"))
            .expect("imports.rs is analyzed");
        let declared = analyzer.declarations(&imports);
        let member = declared
            .iter()
            .find(|unit| unit.identifier() == "all_files")
            .unwrap_or_else(|| panic!("imports.rs declares all_files: {declared:?}"))
            .clone();
        let answer = analyzer.member_family(&member, None);
        assert!(
            answer.is_proven(),
            "{} (parent {:?}): {:?} ({:?})",
            member.fq_name(),
            analyzer.parent_of(&member),
            answer.outcome,
            answer.reason
        );
        let implements: Vec<_> = answer
            .edges
            .iter()
            .filter(|edge| edge.relation == MethodFamilyRelation::Implements)
            .map(|edge| edge.target.fq_name().to_string())
            .collect();
        assert_eq!(implements, ["contracts.Source.all_files"]);
    }
    #[test]
    #[hardwon("30fd8a5b0c4e: a trait with no implementations has a complete empty family")]
    fn a_trait_with_no_implementations_has_a_complete_empty_family() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            r#"
pub trait Unused {
    fn run(&self) -> u32;
}
"#,
        )]);

        let run = definition(&analyzer, "Unused.run");
        assert_eq!(
            family_edges(&analyzer, &run, MethodFamilyRelation::ImplementedBy),
            Vec::<String>::new(),
            "no implementor in the workspace is a complete answer, not an \
             unproven one"
        );
    }
}

/// Trait impls whose trait is written with a crate-qualified path, or imported
/// from another crate of the same Cargo workspace (issue #2775).
#[cfg(test)]
mod cross_crate_tests {

    use crate::analyzer::rust::hierarchy::tests::analyzer_with_files;

    use crate::analyzer::rust::hierarchy::tests::definition;

    use crate::analyzer::rust::hierarchy::tests::workspace_hierarchy;

    use crate::analyzer::rust::hierarchy::*;
    use brokk_bifrost_test_macros::hardwon;

    const CORE_MANIFEST: &str =
        "[package]\nname = \"core-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    const CORE_LIB: &str = "pub mod tool;\n";
    const CORE_TOOL: &str = r#"
pub trait Tool {
    fn name(&self) -> String;
}
"#;

    /// The direct shape: a sibling workspace member names the trait through
    /// the declaring crate's own name.
    #[test]
    #[hardwon("#2775: workspace crate identity was lost when resolving a sibling crate trait")]
    fn a_sibling_workspace_crates_trait_resolves_through_its_own_crate_name() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/core\", \"app\"]\nresolver = \"2\"\n",
            ),
            ("crates/core/Cargo.toml", CORE_MANIFEST),
            ("crates/core/src/lib.rs", CORE_LIB),
            ("crates/core/src/tool.rs", CORE_TOOL),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-crate = { path = \"../crates/core\" }\n",
            ),
            (
                "app/src/lib.rs",
                r#"
use core_crate::tool::Tool;

pub struct Add;

impl Tool for Add {
    fn name(&self) -> String {
        String::from("add")
    }
}
"#,
            ),
        ]);

        assert!(
            hierarchy_has_trait_implementation_relation(
                &workspace_hierarchy(&analyzer),
                "app.Add",
                "core_crate.tool.Tool",
            ),
            "relations: {:?}",
            workspace_hierarchy(&analyzer).relations
        );
    }

    /// The rig shape: the trait is reached through a facade crate that
    /// glob-re-exports the crate that declares it, so `facade::tool` names a
    /// module of neither crate's physical layout.
    #[test]
    #[hardwon("#2775: a facade re-export path failed to resolve the declaring crate trait")]
    fn a_trait_re_exported_by_a_facade_crate_resolves_through_the_facade_path() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\nmembers = [\"crates/core\", \"app\"]\nresolver = \"2\"\n\n[dependencies]\ncore-crate = { path = \"crates/core\" }\n",
            ),
            ("src/lib.rs", "pub use core_crate::*;\n"),
            ("crates/core/Cargo.toml", CORE_MANIFEST),
            ("crates/core/src/lib.rs", CORE_LIB),
            ("crates/core/src/tool.rs", CORE_TOOL),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfacade = { path = \"..\" }\n",
            ),
            (
                "app/src/lib.rs",
                r#"
use facade::tool::Tool;

pub struct Add;

impl Tool for Add {
    fn name(&self) -> String {
        String::from("add")
    }
}
"#,
            ),
        ]);

        assert!(
            hierarchy_has_trait_implementation_relation(
                &workspace_hierarchy(&analyzer),
                "app.Add",
                "core_crate.tool.Tool",
            ),
            "relations: {:?}",
            workspace_hierarchy(&analyzer).relations
        );
        let name = definition(&analyzer, "core_crate.tool.Tool.name");
        let answer = analyzer.member_family(&name, None);
        assert!(answer.is_proven(), "{:?}", answer.reason);
    }

    /// A crate that is not a workspace member stays unresolved: naming a
    /// trait `other::tool::Tool` must not be answered by a same-named
    /// workspace trait.
    #[test]
    #[hardwon("#2775: an external crate path incorrectly matched a same-named workspace trait")]
    fn a_trait_path_into_a_crate_outside_the_workspace_stays_unresolved() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/core\", \"app\"]\nresolver = \"2\"\n",
            ),
            ("crates/core/Cargo.toml", CORE_MANIFEST),
            ("crates/core/src/lib.rs", CORE_LIB),
            ("crates/core/src/tool.rs", CORE_TOOL),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfar-away = \"1\"\n",
            ),
            (
                "app/src/lib.rs",
                r#"
use far_away::tool::Tool;

pub struct Add;

impl Tool for Add {
    fn name(&self) -> String {
        String::from("add")
    }
}
"#,
            ),
        ]);

        assert!(
            !hierarchy_has_trait_implementation_relation(
                &workspace_hierarchy(&analyzer),
                "app.Add",
                "core_crate.tool.Tool",
            ),
            "a registry crate outside the workspace is a real external \
             boundary; a same-named workspace trait must not answer for it"
        );
    }
}

/// Trait impls written inside an inline module that glob-imports the module
/// around it -- the `#[cfg(test)] mod tests { use super::*; }` layout (#2775).
#[cfg(test)]
mod inline_module_tests {

    use crate::analyzer::rust::hierarchy::tests::analyzer_with_files;

    use crate::analyzer::rust::hierarchy::tests::definition;

    use crate::analyzer::rust::hierarchy::tests::family_edges;

    use crate::analyzer::rust::hierarchy::*;
    use brokk_bifrost_test_macros::hardwon;

    /// One unresolved impl inside `mod tests` is enough to make the trait
    /// unenumerable, so the trait's whole family stays unproven until the
    /// inline module's `use super::*` resolves against the module the impl is
    /// actually written in.
    #[test]
    #[hardwon("#2775: an inline module glob import failed to resolve its parent trait")]
    fn an_impl_in_an_inline_module_resolves_the_trait_its_parent_declares() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/tool.rs",
            r#"
pub trait Tool {
    fn name(&self) -> String;
}

pub struct Adder;

impl Tool for Adder {
    fn name(&self) -> String {
        String::from("adder")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub struct Probe;

    impl Tool for Probe {
        fn name(&self) -> String {
            String::from("probe")
        }
    }
}
"#,
        )]);

        let name = definition(&analyzer, "tool.Tool.name");
        assert_eq!(
            family_edges(&analyzer, &name, MethodFamilyRelation::ImplementedBy),
            vec![
                "impl Tool for Adder::fn name(&self) -> String { ... }".to_string(),
                "impl Tool for Probe::fn name(&self) -> String { ... }".to_string(),
            ],
            "the impl inside `mod tests` names the same trait as the one \
             beside it, so both are members of one proven family"
        );
    }

    /// A local declaration shadows the glob import, so the nearer name still
    /// wins and the glob route never turns one answer into an ambiguity.
    #[test]
    #[hardwon("#2775: an inline declaration failed to shadow its glob import")]
    fn a_declaration_in_the_inline_module_shadows_the_glob_imported_one() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/tool.rs",
            r#"
pub trait Tool {
    fn name(&self) -> String;
}

#[cfg(test)]
mod tests {
    use super::*;

    pub trait Tool {
        fn name(&self) -> String;
    }

    pub struct Probe;

    impl Tool for Probe {
        fn name(&self) -> String {
            String::from("probe")
        }
    }
}
"#,
        )]);

        let outer = definition(&analyzer, "tool.Tool.name");
        assert_eq!(
            family_edges(&analyzer, &outer, MethodFamilyRelation::ImplementedBy),
            Vec::<String>::new(),
            "the inline module declares its own `Tool`, which shadows the \
             glob-imported one; the outer trait has no implementor"
        );
        let inner = definition(&analyzer, "tool.tests.Tool.name");
        assert_eq!(
            family_edges(&analyzer, &inner, MethodFamilyRelation::ImplementedBy),
            vec!["impl Tool for Probe::fn name(&self) -> String { ... }".to_string()],
        );
    }
}
