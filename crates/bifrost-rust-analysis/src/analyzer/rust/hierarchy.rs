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
use crate::analyzer::rust::header_evidence::member_family_reason;
#[cfg(test)]
use brokk_bifrost_rust::header_evidence::SpellingSet;

fn effective_hierarchy_cancellation(
    analyzer: &RustAnalyzer,
    scoped_cancellation: Option<&CancellationToken>,
) -> Option<CancellationToken> {
    let enclosing = analyzer.active_query_cancellation();
    match (enclosing, scoped_cancellation) {
        (Some(enclosing), Some(scoped)) => Some(scoped.combined_with_observing_self(&enclosing)),
        (Some(enclosing), None) => Some(enclosing),
        (None, Some(scoped)) => Some(scoped.clone()),
        (None, None) => None,
    }
}

fn hierarchy_capture_scope<'a>(
    analyzer: &'a RustAnalyzer,
    scoped_cancellation: Option<&CancellationToken>,
) -> (AnalyzerQueryScope<'a>, Option<CancellationToken>) {
    let effective = effective_hierarchy_cancellation(analyzer, scoped_cancellation);
    let capture = match effective.as_ref() {
        Some(token) => {
            AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(analyzer, token)
        }
        None => AnalyzerQueryScope::capturing_read_incompleteness(analyzer),
    };
    (capture, effective)
}

/// Conservatively keep any direct where bound that can contribute a trait open.
fn trait_where_may_declare_supertraits(item: tree_sitter::Node<'_>) -> bool {
    let mut cursor = item.walk();
    for clause in item
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "where_clause")
    {
        let mut cursor = clause.walk();
        for predicate in clause
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            if predicate.kind() != "where_predicate" {
                return true;
            }
            let Some(bounds) = predicate.child_by_field_name("bounds") else {
                return true;
            };
            let mut cursor = bounds.walk();
            if brokk_bifrost_rust::syntax::rust_supertrait_bound_entries(bounds, &mut cursor)
                .next()
                .is_some()
            {
                return true;
            }
        }
    }
    false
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
        use crate::analyzer::rust::header_evidence::owner_inventory_reason;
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
        // One context serves the family lookup and the owner selection: one
        // selected operation, and each operational cause recorded once.
        let keep_going = || {
            !cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        };
        let mut headers = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
            self,
            &keep_going,
        );
        let family_completeness =
            rust_member_family_in(self, member, cancellation.as_ref(), &mut *headers).descendants;
        let selected = match rust_member_owner_selections(
            self,
            &mut *headers,
            scope.token(),
            member,
            &|owner, keep_going| self.workspace_trait_spellings_while(owner, keep_going),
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
            // An unproved owning-trait header leaves the contract unavailable;
            // an operational one also says the facts were not available.
            let mut reasons = vec![MemberOwnerInventoryReason::ContractUnavailable];
            if let Some(gap) = headers.operational_gap() {
                let reason = owner_inventory_reason(gap);
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
            return MemberOwnerSelections::new(
                family_completeness,
                MemberOwnerInventoryStatus::Open(reasons),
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
        if let Some(gap) = headers.operational_gap() {
            let reason = owner_inventory_reason(gap);
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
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

/// One Rust member's family, read out of the workspace trait-impl index, with
/// the request's own header context.
fn rust_member_family(
    analyzer: &RustAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> MemberFamilyAnswer {
    let effective = effective_hierarchy_cancellation(analyzer, cancellation);
    let keep_going = || {
        !effective
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    let mut headers = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
        analyzer,
        &keep_going,
    );
    rust_member_family_in(analyzer, member, cancellation, &mut *headers)
}

/// [`rust_member_family`] over a request's context: a request that also reads
/// owner selections shares one context (one selected operation, one stop per
/// cause) across both.
fn rust_member_family_in<'a>(
    analyzer: &RustAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
    headers: &mut dyn brokk_bifrost_rust::graph_support::HierarchyReadContext<'a>,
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

    // An advisory probe's captured gaps must either be forwarded to enclosing
    // frames when acting on its answer, or its answer must be completely discarded.
    let advisory = AnalyzerQueryScope::for_advisory_read(analyzer);
    let probe: Result<bool, RustCargoRouteError> = (|| {
        // Check the parent trait property directly so the probe never builds
        // its whole-file declarations(); is_trait_owner stays unchanged (#21222).
        let implementation = is_rust_trait_impl_member_declaration(analyzer, member);
        match implementation {
            Ok(true) => return Ok(true),
            Err(RustCargoRouteError::Cancelled) => return Err(RustCargoRouteError::Cancelled),
            _ => {}
        }
        if let Some(parent) = analyzer.parent_of(member)
            && brokk_bifrost_rust::graph_support::is_rust_trait_declaration(analyzer, &parent)?
        {
            return Ok(true);
        }
        implementation
    })();
    let probe_gaps = advisory.captured_read_incompleteness();
    drop(advisory);
    if cancelled() || matches!(probe, Err(RustCargoRouteError::Cancelled)) {
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }
    if matches!(probe, Ok(false)) {
        if probe_gaps.is_empty() {
            return MemberFamilyAnswer::no_family(capability, MemberFamilyReason::NotAMethod);
        }
        for reason in probe_gaps {
            brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(reason);
        }
        return MemberFamilyAnswer::incomplete(capability, MemberFamilyReason::HierarchyTruncated);
    }

    let family = match brokk_bifrost_rust::hierarchy::rust_member_family_and_setup_of_while(
        analyzer,
        &mut *headers,
        scope.token(),
        member,
        &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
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
    // An operational header gap decides the product reason of every open
    // channel below: the request is not content, a rerun may answer.
    let open_reason = |reason: MemberFamilyReason| {
        headers
            .operational_gap()
            .map_or(reason, member_family_reason)
    };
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
                    open_reason(MemberFamilyReason::HierarchyTruncated),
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
    if let Some(reason) = reason
        .or_else(|| {
            (!scope.captured_read_incompleteness().is_empty())
                .then_some(MemberFamilyReason::HierarchyTruncated)
        })
        .map(open_reason)
    {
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
        let truncated = HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated);
        if !capture.captured_read_incompleteness().is_empty() && !answer.open.contains(&truncated) {
            answer.open.push(truncated);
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
                return Ok(
                    brokk_bifrost_rust::graph_support::RustProofAnswer::complete(HashSet::default()),
                );
            }
            rust_direct_descendants(self, capture.token(), code_unit, &|| !cancelled())
        })();
        if cancelled() {
            return cancelled_answer();
        }
        match descendants {
            Ok(descendants) => {
                let mut edges: Vec<_> = descendants.value.into_iter().collect();
                edges.sort();
                let mut answer = HierarchyAnswer::complete(edges);
                if !matches!(
                    descendants.completion,
                    brokk_bifrost_rust::graph_support::RustProofCompletion::Complete
                ) {
                    answer.open.push(HierarchyOpenReason::MemberFamily(
                        MemberFamilyReason::CoverageIncomplete,
                    ));
                }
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
        if answer.value.complete
            && matches!(
                answer.completion,
                brokk_bifrost_rust::graph_support::RustProofCompletion::Complete
            )
        {
            Ok(answer.value.value)
        } else {
            Err(RustCargoRouteError::Unavailable)
        }
    }

    fn direct_ancestors_routed(
        &self,
        code_unit: &CodeUnit,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustProofAnswer<
            brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>,
        >,
        RustCargoRouteError,
    > {
        if !self.declares(code_unit.source(), code_unit) {
            return Ok(
                brokk_bifrost_rust::graph_support::RustProofAnswer::complete(
                    brokk_bifrost_rust::graph_support::RustRoutedAnswer::complete(Vec::new()),
                ),
            );
        }
        let is_type = is_rust_struct_declaration(self, code_unit)?
            || is_rust_enum_declaration(self, code_unit)?
            || brokk_bifrost_rust::graph_support::is_rust_union_declaration(self, code_unit)?
            || is_rust_type_alias_declaration(self, code_unit)?;
        if !is_type && is_rust_trait_declaration(self, code_unit)? {
            use brokk_bifrost_rust::graph_support::{
                RustProofAnswer, RustProofCause, RustProofCompletion, RustRoutedAnswer,
            };
            let open = || RustProofAnswer {
                value: RustRoutedAnswer::complete(Vec::new()),
                completion: RustProofCompletion::Open {
                    first: RustProofCause::UnsupportedTraitSupertypes,
                    rest: Vec::new(),
                },
            };
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            match brokk_bifrost_rust::hierarchy::generated_surface_reasons(
                self, code_unit, keep_going,
            ) {
                Ok(reasons) if reasons.is_empty() => {}
                Err(RustCargoRouteError::Cancelled) => return Err(RustCargoRouteError::Cancelled),
                _ => return Ok(open()),
            }
            let scope = AnalyzerQueryScope::new(self);
            let Some(parsed) = self.prepared_syntax(scope.token(), code_unit.source()) else {
                return Ok(open());
            };
            let ranges = self.ranges(code_unit);
            if ranges.is_empty() {
                return Ok(open());
            }
            for range in ranges {
                if !keep_going() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                let Some(node) = parsed
                    .tree()
                    .root_node()
                    .named_descendant_for_byte_range(range.start_byte, range.end_byte)
                else {
                    return Ok(open());
                };
                if node.kind() != "trait_item" {
                    return Ok(open());
                }
                match brokk_bifrost_rust::hierarchy::enclosing_generated_surface_boundary(
                    node,
                    parsed.source(),
                    keep_going,
                ) {
                    Some(false) => {}
                    Some(true) => return Ok(open()),
                    None => return Err(RustCargoRouteError::Cancelled),
                }
                if node.has_error() || node.is_missing() {
                    return Ok(open());
                }
                let Some(name) = node.child_by_field_name("name") else {
                    return Ok(open());
                };
                if brokk_bifrost_rust::declarations::rust_node_text(name, parsed.source()).trim()
                    != code_unit.identifier()
                {
                    return Ok(open());
                }
                if node.child_by_field_name("bounds").is_some_and(|bounds| {
                    let mut cursor = bounds.walk();
                    brokk_bifrost_rust::syntax::rust_supertrait_bound_entries(bounds, &mut cursor)
                        .next()
                        .is_some()
                }) || trait_where_may_declare_supertraits(node)
                {
                    return Ok(open());
                }
            }
            return Ok(RustProofAnswer::complete(RustRoutedAnswer::complete(
                Vec::new(),
            )));
        }
        if !is_type {
            return Ok(
                brokk_bifrost_rust::graph_support::RustProofAnswer::complete(
                    brokk_bifrost_rust::graph_support::RustRoutedAnswer::complete(Vec::new()),
                ),
            );
        }
        let scope = AnalyzerQueryScope::new(self);
        rust_direct_ancestors_answer(self, scope.token(), code_unit, keep_going)
    }

    fn project_direct_ancestors(
        &self,
        answer: brokk_bifrost_rust::graph_support::RustProofAnswer<
            brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>,
        >,
    ) -> HierarchyAnswer {
        let mut projected = if answer.value.complete {
            HierarchyAnswer::complete(answer.value.value)
        } else {
            self.record_hierarchy_error(RustCargoRouteError::Unavailable);
            HierarchyAnswer {
                open: vec![HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                )],
                ..HierarchyAnswer::complete(answer.value.value)
            }
        };
        if !matches!(
            answer.completion,
            brokk_bifrost_rust::graph_support::RustProofCompletion::Complete
        ) {
            projected.open.push(HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::CoverageIncomplete,
            ));
        }
        projected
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
#[path = "../../../../../test-support/declaration_facts_pack.rs"]
mod declaration_facts_pack;

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::hierarchy::*;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    /// One answer per trait-impl header of `file`, in source order, from one
    /// reader.
    fn header_answers(
        analyzer: &RustAnalyzer,
        reader: &mut dyn brokk_bifrost_rust::graph_support::HierarchyReadContext<'_>,
        suffix: &str,
    ) -> Vec<(
        String,
        brokk_bifrost_rust::graph_support::RustImplTraitHeader,
    )> {
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path().ends_with(suffix))
            .expect("analyzed file");
        let facts = analyzer
            .canonical_rust_hierarchy_source_facts(&file, &|| true)
            .unwrap();
        let impls: Vec<_> = facts
            .items
            .impls
            .iter()
            .filter(|fact| fact.trait_type.is_some())
            .collect();
        let declarations: Vec<_> = impls.iter().map(|fact| fact.declaration).collect();
        let answers = reader.read(&file, facts.as_ref(), &declarations).unwrap();
        let source = std::fs::read_to_string(file.abs_path()).unwrap();
        impls
            .iter()
            .zip(answers)
            .map(|(fact, answer)| {
                let (start, end) = facts.impl_spans[&fact.declaration];
                (source[start..end].to_owned(), answer)
            })
            .collect()
    }

    #[test]
    fn open_proof_reads_retain_hierarchy_and_usage_positives() {
        use brokk_bifrost_rust::graph_support::{
            RustFactSource, RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        use brokk_bifrost_rust::hierarchy::{
            rust_direct_ancestors_answer, rust_direct_descendants,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"prep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); } pub struct S; impl Contract for S { fn run(&self) {} }",
            ),
        ]);
        let owner = definition(&analyzer, "prep.Contract");
        let member = definition(&analyzer, "prep.Contract.run");
        let subject = definition(&analyzer, "prep.S");
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                super::super::TEST_OPEN_PROOFS.with(|slot| slot.set(false));
            }
        }
        let _reset = Reset;
        super::super::TEST_OPEN_PROOFS.with(|slot| slot.set(true));
        let scope = AnalyzerQueryScope::new(&analyzer);
        let ancestors =
            rust_direct_ancestors_answer(&analyzer, scope.token(), &subject, &|| true).unwrap();
        assert!(matches!(
            &ancestors.completion,
            RustProofCompletion::Open { first, rest } if
                first == &RustProofCause::GeneratedSurface(RustGeneratedSurfaceReason::GeneratedSurface)
                || rest.contains(&RustProofCause::GeneratedSurface(RustGeneratedSurfaceReason::GeneratedSurface))
        ));
        assert!(ancestors.value.value.contains(&owner));
        let descendants =
            rust_direct_descendants(&analyzer, scope.token(), &owner, &|| true).unwrap();
        assert!(!matches!(
            descendants.completion,
            RustProofCompletion::Complete
        ));
        assert!(descendants.value.contains(&subject));
        let mut headers = analyzer.hierarchy_read_context(&|| true);
        let usage = analyzer
            .rust_trait_member_implementations_in(&member, &mut *headers, &|_| true)
            .unwrap()
            .unwrap();
        assert!(!matches!(usage.completion, RustProofCompletion::Complete));
        assert_eq!(usage.implementations.len(), 1);
        let family = analyzer.member_family(&member, None);
        assert!(!family.is_proven());
        assert!(!established_family_edges(&family, MethodFamilyRelation::ImplementedBy).is_empty());
    }

    #[test]
    fn inactive_headers_exclude_proofs_but_keep_matching_navigation_candidates() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_core::hash::HashSet;
        use brokk_bifrost_rust::graph_support::{
            HierarchyReadContext, RustImplHeaderOpen, RustImplTraitHeader, RustInactiveTrait,
            rust_trait_member_implementations, rust_trait_member_implementations_navigation,
        };
        use brokk_bifrost_rust::header_evidence::{HeaderGap, Implements, WhichTrait};
        use brokk_bifrost_rust::hierarchy::{
            RustHierarchySourceFacts, rust_implicit_impl_callers_for_file,
        };
        struct Inactive<'a> {
            keep: &'a dyn Fn() -> bool,
            matching: CodeUnit,
            unrelated: CodeUnit,
            reads: usize,
        }
        impl<'a> HierarchyReadContext<'a> for Inactive<'a> {
            fn keep_going(&self) -> &'a (dyn Fn() -> bool + 'a) {
                self.keep
            }
            fn operational_gap(&self) -> Option<HeaderGap> {
                None
            }
            fn cfg_conditional(
                &mut self,
                _: &ProjectFile,
                _: &RustHierarchySourceFacts,
                ids: &[SourceDeclarationId],
            ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError> {
                Ok(ids.iter().copied().collect())
            }
            fn read(
                &mut self,
                _: &ProjectFile,
                facts: &RustHierarchySourceFacts,
                ids: &[SourceDeclarationId],
            ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError> {
                self.reads += ids.len();
                if ids.is_empty() {
                    return Ok(Vec::new());
                }
                assert_eq!(facts.items.impls.len(), 2);
                Ok(ids
                    .iter()
                    .map(|id| {
                        let trait_unit = if *id == facts.items.impls[0].declaration {
                            &self.matching
                        } else {
                            assert_eq!(*id, facts.items.impls[1].declaration);
                            &self.unrelated
                        };
                        RustImplTraitHeader::ProvedInactive(RustInactiveTrait::Workspace(
                            trait_unit.clone(),
                        ))
                    })
                    .collect())
            }
        }
        let (fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"prep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod a { pub trait Contract { fn run(&self); } } pub mod b { pub trait Contract { fn run(&self); } } mod impls;",
            ),
            (
                "src/impls.rs",
                "pub struct A; pub struct B; impl crate::a::Contract for A { fn run(&self) {} } impl crate::b::Contract for B { fn run(&self) {} }",
            ),
        ]);
        let owner = definition(&analyzer, "prep.a.Contract");
        let other = definition(&analyzer, "prep.b.Contract");
        let member = definition(&analyzer, "prep.a.Contract.run");
        let inactive =
            RustImplTraitHeader::ProvedInactive(RustInactiveTrait::Workspace(owner.clone()));
        assert!(matches!(inactive.which_trait(), WhichTrait::Inactive));
        assert_eq!(inactive.implements(&owner), Implements::Excluded);
        assert_eq!(inactive.navigation_implements(&owner), Implements::Proved);
        assert_eq!(inactive.navigation_implements(&other), Implements::Excluded);
        assert!(matches!(
            RustImplTraitHeader::ProvedInactive(RustInactiveTrait::Open(
                RustImplHeaderOpen::Unresolved
            ))
            .navigation_implements(&owner),
            Implements::Gap(_)
        ));
        assert_eq!(
            RustImplTraitHeader::ProvedInactive(RustInactiveTrait::External)
                .navigation_implements(&owner),
            Implements::Excluded
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        let keep = || true;
        let mut headers = Inactive {
            keep: &keep,
            matching: owner.clone(),
            unrelated: other,
            reads: 0,
        };
        let spellings = |_: &_| Ok(SpellingSet::complete(vec!["Contract".to_owned()]));
        let proof = rust_trait_member_implementations(
            &analyzer,
            &mut headers,
            &member,
            &spellings,
            &|_| true,
        )
        .unwrap()
        .unwrap();
        assert!(headers.reads >= 2);
        assert!(proof.implementations.is_empty());
        let nav = rust_trait_member_implementations_navigation(
            &analyzer,
            &mut headers,
            &member,
            &spellings,
            &|_| true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            nav.implementations,
            vec![definition(&analyzer, "prep.impls.A.run")]
        );
        let impl_file = ProjectFile::new(fixture.project_root(), "src/impls.rs");
        let callers =
            rust_implicit_impl_callers_for_file(&analyzer, &mut headers, scope.token(), &impl_file)
                .unwrap();
        assert!(headers.reads >= 4);
        assert!(callers.is_empty());
    }

    #[test]
    fn impl_trait_headers_classify_and_share_one_operation() {
        use brokk_bifrost_rust::graph_support::{RustFactSource, RustImplTraitHeader as H};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"cls\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "mod other;\npub trait Local {}\npub struct A;\npub struct B;\n\
                 impl Local for A {}\nimpl Missing for B {}\nimpl Default for A { fn default() -> Self { A } }\n\
                 impl std::fmt::Display for B { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { Ok(()) } }\n",
            ),
            (
                "src/other.rs",
                "use crate::Local;\nuse crate::B;\nstruct C;\nimpl Local for C {}\nimpl Local for B {}\n",
            ),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let local = definition(&analyzer, "cls.Local");
        crate::analyzer::rust::native_points::reset_rust_definition_operation_open_count_for_test();
        let mut reader = analyzer.hierarchy_read_context(&|| true);
        assert_eq!(
            crate::analyzer::rust::native_points::rust_definition_operation_open_count_for_test(),
            0,
            "a reader opens nothing until it must read a header"
        );
        let lib = header_answers(&analyzer, &mut *reader, "src/lib.rs");
        let other = header_answers(&analyzer, &mut *reader, "src/other.rs");
        assert_eq!(
            crate::analyzer::rust::native_points::rust_definition_operation_open_count_for_test(),
            1,
            "one operation serves every residual header of the request: {lib:?} {other:?}"
        );
        let kinds: Vec<_> = lib.iter().map(|(_, answer)| answer.clone()).collect();
        assert_eq!(kinds[0], H::Workspace(local.clone()), "{lib:?}");
        assert_eq!(
            kinds[1],
            H::Open(brokk_bifrost_rust::graph_support::RustImplHeaderOpen::Unresolved),
            "{lib:?}"
        );
        assert_eq!(kinds[2], H::External, "bare prelude trait: {lib:?}");
        assert_eq!(kinds[3], H::External, "qualified std trait: {lib:?}");
        assert!(
            other
                .iter()
                .all(|(_, answer)| *answer == H::Workspace(local.clone())),
            "{other:?}"
        );
        assert!(scope.store_error().is_none());
    }

    #[test]
    fn the_workspace_graph_reads_every_files_impl_headers_through_one_operation() {
        use crate::analyzer::rust::native_graph::build_rust_native_workspace_graph_for_files;
        let mut files = vec![
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"onop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned(),
            ),
            (
                "src/lib.rs".to_owned(),
                "mod m0;\nmod m1;\nmod m2;\n".to_owned(),
            ),
        ];
        for index in 0..3 {
            files.push((
                format!("src/m{index}.rs"),
                format!(
                    "pub struct T{index};\n\
                     impl Default for T{index} {{ fn default() -> Self {{ T{index} }} }}\n\
                     impl std::fmt::Display for T{index} {{ fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {{ Ok(()) }} }}\n"
                ),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (_fixture, analyzer) = analyzer_with_files(&borrowed);
        let rust_files = analyzer
            .get_analyzed_files()
            .into_iter()
            .filter(|file| file.rel_path().to_string_lossy().ends_with(".rs"))
            .collect::<Vec<_>>();
        assert!(rust_files.len() >= 4);
        crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test();
        build_rust_native_workspace_graph_for_files(
            &analyzer,
            &rust_files,
            8,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .expect("projection");
        assert!(
            crate::analyzer::rust::impl_trait_header::take_header_reads_for_test() >= 6,
            "every file's trait impls were read as headers"
        );
        assert_eq!(
            brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test(),
            1,
            "one selected operation serves the whole graph request, header reads included"
        );
    }

    /// A row names one placement of the trait or the self type it binds, so a
    /// row is taken only when every declaration file it trusts is mounted once.
    /// The reads counted are the residual (locator) header reads: a trusted row
    /// needs none, so a count of zero would mean the row was taken.
    #[test]
    fn a_row_is_never_taken_through_a_multi_mounted_trait_or_self_type_file() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let manifest = "[package]\nname = \"pl\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/lib.rs\"\n[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n";
        // The trait file is mounted by the library and by the binary; the impl
        // file is mounted once.
        let (_fixture, trait_case) = analyzer_with_files(&[
            ("Cargo.toml", manifest),
            (
                "src/lib.rs",
                "#[path = \"shared.rs\"] pub mod shared; mod imp;",
            ),
            (
                "src/main.rs",
                "#[path = \"shared.rs\"] mod shared; fn main() {}",
            ),
            ("src/shared.rs", "pub trait Runner { fn run(&self); }"),
            (
                "src/imp.rs",
                "use crate::shared::Runner; pub struct S; impl Runner for S { fn run(&self) {} }",
            ),
        ]);
        let run = definition(&trait_case, "pl.shared.Runner.run");
        let impl_run = definition(&trait_case, "pl.imp.S.run");
        let _ = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        let family = trait_case.member_family(&impl_run, None);
        let trait_reads = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        assert!(
            trait_reads > 0,
            "the impl bound to a multi-mounted trait is read, not taken from a row: {family:?}"
        );
        let found = trait_member_implementations_for_test(&trait_case, &run, &|owner| {
            Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]))
        })
        .unwrap()
        .unwrap();
        let reads = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        assert!(
            reads > 0,
            "trait-member implementations read the multi-mounted trait's impl header: {found:?}"
        );

        // The self type's file is mounted twice; the trait and impl are not.
        let (_fixture, subject_case) = analyzer_with_files(&[
            ("Cargo.toml", manifest),
            (
                "src/lib.rs",
                "pub trait Runner { fn run(&self); } #[path = \"shared.rs\"] pub mod shared; mod imp;",
            ),
            (
                "src/main.rs",
                "#[path = \"shared.rs\"] mod shared; fn main() {}",
            ),
            ("src/shared.rs", "pub struct Service;"),
            (
                "src/imp.rs",
                "use crate::Runner; use crate::shared::Service; impl Runner for Service { fn run(&self) {} }",
            ),
        ]);
        let run = definition(&subject_case, "pl.Runner.run");
        let _ = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        let family = subject_case.member_family(&run, None);
        let subject_reads = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        assert!(
            subject_reads > 0,
            "the impl row whose subject sits in a multi-mounted file is read, not taken: {family:?}"
        );

        // Control: with every file mounted once, the row binds the impl and no
        // header is read.
        let (_fixture, single) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"pl\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Runner { fn run(&self); } mod shared; mod imp;",
            ),
            ("src/shared.rs", "pub struct Service;"),
            (
                "src/imp.rs",
                "use crate::Runner; use crate::shared::Service; impl Runner for Service { fn run(&self) {} }",
            ),
        ]);
        let run = definition(&single, "pl.Runner.run");
        let _ = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        let family = single.member_family(&run, None);
        assert_eq!(
            crate::analyzer::rust::impl_trait_header::take_header_reads_for_test(),
            0,
            "control: a uniquely placed row binds without a header read: {family:?}"
        );
    }

    #[test]
    fn cancelling_during_an_implicit_caller_read_is_the_graphs_cancelled_outcome() {
        use crate::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        let mut files = vec![
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"cx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned(),
            ),
            ("src/lib.rs".to_owned(), "mod m0;\nmod m1;\n".to_owned()),
        ];
        for index in 0..2 {
            files.push((
                format!("src/m{index}.rs"),
                format!(
                    "pub struct T{index};\nimpl Default for T{index} {{ fn default() -> Self {{ T{index} }} }}\n"
                ),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (fixture, analyzer) = analyzer_with_files(&borrowed);
        let rust_files = analyzer
            .get_analyzed_files()
            .into_iter()
            .filter(|file| file.rel_path().to_string_lossy().ends_with(".rs"))
            .collect::<Vec<_>>();
        // The hierarchy facts read of the last module is cancelled (through
        // the enclosing query's token, not the graph's own): the read happens
        // inside the graph's implicit-caller pass.
        let query_token = brokk_bifrost_core::cancellation::CancellationToken::new();
        let _query = AnalyzerQueryScope::with_cancellation(&analyzer, &query_token);
        let (outcome, hits) = crate::analyzer::rust::test_support::with_cancelled_hierarchy_facts(
            brokk_bifrost_core::analyzer::model::ProjectFile::new(
                fixture.project_root(),
                "src/m1.rs",
            ),
            || {
                build_rust_native_workspace_graph_for_files(
                    &analyzer,
                    &rust_files,
                    8,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
            },
        );
        assert!(
            hits > 0,
            "the implicit-caller pass reached the cancelled file"
        );
        assert!(
            matches!(outcome, Ok(RustNativeWorkspaceGraphOutcome::Cancelled)),
            "a cancelled header read is a cancelled graph, not a store failure"
        );
    }

    /// The family census asks whether each bound impl's Self-type file is
    /// multi-mounted: with N impls whose Self types live in one file, that
    /// file's placement is computed once for the request (it was once per
    /// impl, quadratic in the impls).
    #[test]
    fn the_family_census_computes_each_files_placement_once() {
        let impls = (0..6)
            .map(|index| format!("use crate::types::S{index};\nimpl Contract for S{index} {{ fn run(&self) {{}} }}\n"))
            .collect::<String>();
        let types = (0..6)
            .map(|index| format!("pub struct S{index};\n"))
            .collect::<String>();
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub mod types;\npub mod impls;\npub trait Contract { fn run(&self); }\n",
            ),
            ("src/types.rs", types.as_str()),
            (
                "src/impls.rs",
                format!("use crate::Contract;\n{impls}").as_str(),
            ),
        ]);
        let member = definition(&analyzer, "Contract.run");
        brokk_bifrost_rust::graph_support::take_mount_computes_for_test();
        let answer = analyzer.member_family(&member, None);
        assert!(answer.is_proven(), "{answer:?}");
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy).len(),
            6,
            "{answer:?}"
        );
        // lib.rs (the trait), impls.rs (the impls) and types.rs (the Self
        // types): three files, however many impls.
        assert_eq!(
            brokk_bifrost_rust::graph_support::take_mount_computes_for_test(),
            3
        );
    }

    /// Many cfg-conditional impls of one trait each leave one header gap: the
    /// gaps keep the order they were found in and none is duplicated (the
    /// membership test is a set, not a scan of the list).
    #[test]
    fn many_header_gaps_keep_their_order_without_duplicates() {
        let impls = (0..40)
            .map(|index| {
                format!(
                    "pub struct S{index};\n#[cfg(feature = \"one\")]\nimpl Contract for S{index} {{ fn run(&self) {{}} }}\n"
                )
            })
            .collect::<String>();
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"gp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\none = []\n",
            ),
            (
                "src/lib.rs",
                format!("pub trait Contract {{ fn run(&self); }}\n{impls}").as_str(),
            ),
        ]);
        let member = definition(&analyzer, "gp.Contract.run");
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let keep_going = || true;
        let mut headers = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
            &analyzer,
            &keep_going,
        );
        let found = analyzer
            .rust_trait_member_implementations_in(&member, &mut *headers, &|_| true)
            .expect("scan")
            .expect("a trait member");
        assert_eq!(found.header_gaps.len(), 40, "{:?}", found.header_gaps);
        let starts = found
            .header_gaps
            .iter()
            .map(|gap| gap.start_byte)
            .collect::<Vec<_>>();
        assert!(
            starts.windows(2).all(|pair| pair[0] < pair[1]),
            "gaps are in source order with no duplicate: {starts:?}"
        );
    }

    /// The trait-implementation nomination checks cancellation between the
    /// rows and spellings it materialises: its checks grow with the rows, and
    /// a request cancelled at any of them is `Cancelled`, never a partial
    /// nomination.
    #[test]
    fn cancelling_mid_nomination_is_cancelled() {
        use brokk_bifrost_rust::graph_support::impl_files_of_trait_proof_while;
        let mut files = vec![
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"nm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned(),
            ),
            (
                "src/lib.rs".to_owned(),
                format!(
                    "pub trait Contract {{ fn run(&self); }}\n{}",
                    (0..20)
                        .map(|index| format!("mod m{index};\n"))
                        .collect::<String>()
                ),
            ),
        ];
        for index in 0..20 {
            files.push((
                format!("src/m{index}.rs"),
                format!(
                    "use crate::Contract;\npub struct S{index};\nimpl Contract for S{index} {{ fn run(&self) {{}} }}\n"
                ),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (_fixture, analyzer) = analyzer_with_files(&borrowed);
        let owner = definition(&analyzer, "nm.Contract");
        let spellings = SpellingSet::complete(vec!["Contract".into(), "Renamed".into()]);
        let run = |budget: usize| {
            let calls = std::cell::Cell::new(0usize);
            let keep_going = || {
                calls.set(calls.get() + 1);
                calls.get() <= budget
            };
            let outcome =
                impl_files_of_trait_proof_while(&analyzer, &owner, &spellings, &keep_going);
            (outcome, calls.get())
        };
        // The first run warms the analyzer's caches; the sweep is over the
        // warm run's checks.
        run(usize::MAX).0.expect("an uncancelled nomination");
        let (full, calls) = run(usize::MAX);
        let nominated = full.expect("an uncancelled nomination");
        assert_eq!(nominated.value.len(), 21, "{nominated:?}");
        // One check per trait-impl row (twenty), per spelling and per
        // occurrence row: the checks grow with the rows.
        assert!(calls >= 20, "{calls} cancellation checks");
        for budget in 0..calls {
            assert!(
                matches!(run(budget).0, Err(RustCargoRouteError::Cancelled)),
                "budget {budget} of {calls}"
            );
        }
    }

    /// A cancelled alias-inventory read under a header read is the graph's
    /// cancelled outcome: not an unavailable header, not an incomplete graph
    /// and not a provider stop.
    #[test]
    fn a_cancelled_alias_inventory_read_is_the_graphs_cancelled_outcome() {
        use crate::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        use crate::analyzer::rust::test_support::{InventoryFault, with_inventory_fault};
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, QueryReadIncomplete};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"al\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub struct T;\nimpl Default for T { fn default() -> Self { T } }\n",
            ),
        ]);
        let files = analyzer
            .get_analyzed_files()
            .into_iter()
            .filter(|file| file.rel_path().to_string_lossy().ends_with(".rs"))
            .collect::<Vec<_>>();
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (outcome, hits) = with_inventory_fault(
            LookupKind::RustModuleImportCandidateInventory,
            InventoryFault::Cancelled,
            || {
                build_rust_native_workspace_graph_for_files(
                    &analyzer,
                    &files,
                    8,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
            },
        );
        assert!(hits > 0, "the alias inventory read ran");
        assert!(
            matches!(outcome, Ok(RustNativeWorkspaceGraphOutcome::Cancelled)),
            "a cancelled alias inventory read is a cancelled graph"
        );
        let provider_stops = capture
            .captured_read_incompleteness()
            .into_iter()
            .filter(|reason| {
                matches!(
                    reason,
                    QueryReadIncomplete::ProofStopped {
                        stop: ProofStop::Provider(_),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(provider_stops, 0, "no provider stop is recorded");
    }

    /// The gap of an unproved header is evidence in the projection, not a flag
    /// on one outcome: an aggregate over disjoint contributions recomputes its
    /// completeness from that evidence.
    #[test]
    fn an_unproved_header_gap_survives_aggregation_of_disjoint_projections() {
        use crate::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
            EdgeCompleteness, EdgeIncompleteReason,
        };
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::{
            SelectedWorkspaceUsageGraphProjectionOutcome as Merged,
            aggregate_disjoint_workspace_usage_projections,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"agg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\none = []\n",
            ),
            (
                "src/lib.rs",
                "pub trait Run { fn run(&self); }\nmod open;\nmod clean;\n",
            ),
            (
                "src/open.rs",
                "use crate::Run;\npub struct A;\n#[cfg(feature = \"one\")]\nimpl Run for A { fn run(&self) {} }\n",
            ),
            (
                "src/clean.rs",
                "use crate::Run;\npub struct B;\nimpl Run for B { fn run(&self) {} }\n",
            ),
        ]);
        let file = |name: &str| {
            analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path().ends_with(name))
                .expect("analyzed file")
        };
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        let build = |name: &str| {
            build_rust_native_workspace_graph_for_files(&analyzer, &[file(name)], 8, &token)
                .expect("projection")
        };
        let RustNativeWorkspaceGraphOutcome::Incomplete(open) = build("open.rs") else {
            panic!("an unproved impl header makes its own projection incomplete");
        };
        assert!(matches!(
            &open.forward_completeness,
            EdgeCompleteness::Incomplete { reasons }
                if reasons.contains(&EdgeIncompleteReason::ForwardResolutionIncomplete)
        ));
        let RustNativeWorkspaceGraphOutcome::Complete(clean) = build("clean.rs") else {
            panic!("a plain impl projects completely");
        };
        let merged = aggregate_disjoint_workspace_usage_projections(
            &[clean, open],
            analyzer.project().analysis_generation(),
            &token,
        )
        .expect("aggregate");
        let Merged::Incomplete(merged) = merged else {
            panic!("the open header's gap survives the merge");
        };
        assert!(matches!(
            &merged.forward_completeness,
            EdgeCompleteness::Incomplete { reasons }
                if reasons.contains(&EdgeIncompleteReason::ForwardResolutionIncomplete)
        ));
    }

    /// A scoped graph reads the impl headers of every file it has a node in,
    /// not only its callers' files: a callee declared in another file keeps its
    /// trait-method and self-type endpoints, as in an unscoped graph.
    #[test]
    fn a_scoped_graph_keeps_the_trait_endpoints_of_a_callee_in_another_file() {
        use crate::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"sc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Run { fn run(&self); }\nmod callee;\nmod caller;\n",
            ),
            (
                "src/callee.rs",
                "use crate::Run;\npub struct S;\nimpl Run for S { fn run(&self) {} }\n",
            ),
            (
                "src/caller.rs",
                "pub fn go(s: &crate::callee::S) { crate::callee::S::run(s); }\n",
            ),
        ]);
        let file = |name: &str| {
            analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path().ends_with(name))
                .expect("analyzed file")
        };
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        let graph =
            build_rust_native_workspace_graph_for_files(&analyzer, &[file("caller.rs")], 8, &token)
                .expect("projection");
        let (RustNativeWorkspaceGraphOutcome::Complete(graph)
        | RustNativeWorkspaceGraphOutcome::Incomplete(graph)) = graph
        else {
            panic!("the scoped graph projects");
        };
        let names = graph
            .nodes
            .iter()
            .map(|node| {
                (
                    node.primary
                        .source()
                        .rel_path()
                        .to_string_lossy()
                        .into_owned(),
                    node.primary.short_name().to_string(),
                )
            })
            .collect::<Vec<_>>();
        for expected in [("src/callee.rs", "S"), ("src/lib.rs", "Run.run")] {
            assert!(
                names
                    .iter()
                    .any(|(file, name)| file.ends_with(expected.0) && name == expected.1),
                "{expected:?} is a node of the scoped graph: {names:?}"
            );
        }
    }

    /// Both header entry points resolve an aliased trait under an active operation.
    #[test]
    fn borrowed_header_reads_use_active_operation_route_frame() {
        use crate::analyzer::rust::impl_trait_header::{HierarchyContext, header_of_impl_node};
        use crate::analyzer::rust::native_points::RustDefinitionOperationFactory;
        use crate::analyzer::rust::std_types::model_proof_resolver;
        use brokk_bifrost_rust::graph_support::{
            HierarchyReadContext, MountMemo, RustImplTraitHeader,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::{
            SelectedOperationOpenOutcome, rust_selected_operation_active,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"frame_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Contract {} use self::Contract as Named; pub struct Item; impl Named for Item {}",
            ),
        ]);
        let asked = definition(&analyzer, "frame_test.Contract");
        let file = asked.source().clone();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let parsed = analyzer.prepared_syntax(scope.token(), &file).unwrap();
        let facts = analyzer
            .canonical_rust_hierarchy_source_facts(&file, &|| true)
            .unwrap();
        let declaration = facts.items.impls[0].declaration;
        let (start, end) = facts.impl_spans[&declaration];
        let node = parsed
            .tree()
            .root_node()
            .descendant_for_byte_range(start, end)
            .unwrap();
        let cancellation = CancellationToken::new();
        let factory = RustDefinitionOperationFactory::new(&analyzer, &cancellation).unwrap();
        let mut operation = match factory.open(&cancellation).unwrap() {
            SelectedOperationOpenOutcome::Ready(operation) => operation,
            other => panic!("selected operation: {other:?}"),
        };
        assert!(rust_selected_operation_active());
        let resolver =
            model_proof_resolver(&analyzer, &factory, &mut *operation, Some(&cancellation))
                .unwrap();
        let mut headers = HierarchyContext::borrowing(&analyzer, &*resolver, &|| true);
        let answers = headers.read(&file, &facts, &[declaration]).unwrap();
        assert_eq!(answers, vec![RustImplTraitHeader::Workspace(asked.clone())]);
        let answer = header_of_impl_node(
            &analyzer,
            &*resolver,
            &file,
            &parsed,
            node,
            &mut MountMemo::default(),
        )
        .unwrap();
        assert_eq!(answer, RustImplTraitHeader::Workspace(asked));
    }

    /// Trait applicability asks a workspace trait of the native header: a
    /// header that is open (a cfg-hidden import, another mount, a same-named
    /// non-trait) may apply and is never an exclusion, and only a proved other
    /// trait excludes. Model identities keep `resolve_trait` (#20575).
    type HeaderCase<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str, &'a str);

    #[test]
    fn workspace_trait_applicability_reads_the_native_header() {
        use crate::analyzer::rust::impl_trait_header::header_of_impl_node;
        use brokk_bifrost_rust::graph_support::{RustImplHeaderOpen as Open, RustImplTraitHeader};
        use brokk_bifrost_rust::header_evidence::Implements;
        let manifest = "[package]\nname = \"ap\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\none = []\n";
        let two_targets = "[package]\nname = \"ap\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/lib.rs\"\n[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n";
        let cases: Vec<HeaderCase<'_>> = vec![
            (
                "plain",
                vec![
                    ("Cargo.toml", manifest),
                    (
                        "src/lib.rs",
                        "pub trait Run {}\npub struct S;\nimpl Run for S {}\n",
                    ),
                ],
                "src/lib.rs",
                "ap.Run",
            ),
            (
                "cfg-hidden alternative",
                vec![
                    ("Cargo.toml", manifest),
                    (
                        "src/lib.rs",
                        "pub mod a { pub trait Run {} }\npub mod b { pub trait Run {} }\n#[cfg(feature = \"one\")] use a::Run;\n#[cfg(not(feature = \"one\"))] use b::Run;\npub struct S;\n#[cfg(not(feature = \"one\"))] impl Run for S {}\n",
                    ),
                ],
                "src/lib.rs",
                "ap.b.Run",
            ),
            (
                "multi-mounted file",
                vec![
                    ("Cargo.toml", two_targets),
                    (
                        "src/lib.rs",
                        "pub trait Runner {}\n#[path = \"shared.rs\"] pub mod lib_inner;\n",
                    ),
                    (
                        "src/main.rs",
                        "#[path = \"shared.rs\"] mod bin_inner; fn main() {}\n",
                    ),
                    (
                        "src/shared.rs",
                        "use super::Runner; pub struct Service; impl Runner for Service {}\n",
                    ),
                ],
                "src/shared.rs",
                "ap.Runner",
            ),
            (
                "same-named non-trait",
                vec![
                    ("Cargo.toml", manifest),
                    ("src/lib.rs", "pub trait Run {}\nmod other;\n"),
                    (
                        "src/other.rs",
                        "pub struct Run;\npub struct S;\nimpl Run for S {}\n",
                    ),
                ],
                "src/other.rs",
                "ap.Run",
            ),
        ];
        for (label, files, impl_file, asked_name) in cases {
            let (_fixture, analyzer) = analyzer_with_files(&files);
            let asked = definition(&analyzer, asked_name);
            let file = analyzer
                .get_analyzed_files()
                .into_iter()
                .find(|file| file.rel_path().ends_with(impl_file))
                .expect("impl file");
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let parsed = analyzer
                .prepared_syntax(_scope.token(), &file)
                .expect("syntax");
            let mut pending = vec![parsed.tree().root_node()];
            let mut impl_node = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "impl_item" {
                    impl_node = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            let proof = crate::analyzer::rust::std_types::RustTypeProof::new(&analyzer).unwrap();
            brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test();
            let header = header_of_impl_node(
                &analyzer,
                proof.resolver(),
                &file,
                &parsed,
                impl_node.expect("an impl item"),
                &mut brokk_bifrost_rust::graph_support::MountMemo::default(),
            )
            .unwrap();
            // The applicability path opens at most the resolver's own one
            // operation, and none for a header a gate answers before it.
            let opens = brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test();
            let gated = matches!(label, "cfg-hidden alternative" | "multi-mounted file");
            assert_eq!(opens, usize::from(!gated), "{label}: operation opens");
            match label {
                "plain" => {
                    assert_eq!(
                        header,
                        RustImplTraitHeader::Workspace(asked.clone()),
                        "{label}"
                    );
                    assert_eq!(header.implements(&asked), Implements::Proved);
                }
                "cfg-hidden alternative" => {
                    assert_eq!(
                        header,
                        RustImplTraitHeader::Open(Open::Incomplete),
                        "{label}"
                    );
                    assert!(matches!(header.implements(&asked), Implements::Gap(_)));
                }
                "multi-mounted file" => {
                    assert_eq!(
                        header,
                        RustImplTraitHeader::Open(Open::MultiMounted),
                        "{label}"
                    );
                    assert!(matches!(header.implements(&asked), Implements::Gap(_)));
                }
                _ => {
                    assert!(
                        matches!(header, RustImplTraitHeader::Open(_)),
                        "{label}: a same-named non-trait is not a workspace trait: {header:?}"
                    );
                    assert!(
                        matches!(header.implements(&asked), Implements::Gap(_)),
                        "{label}: never an exclusion of the workspace trait"
                    );
                }
            }
        }
    }

    /// No memo holds an answer derived from an operational header gap without
    /// its stop: a second owner-selection request recomputes (it is not
    /// admitted), so it reads the header again and the stop is recorded again,
    /// once per request. A structural gap is content and is memoized.
    #[test]
    fn an_operational_header_gap_is_never_memoized_without_its_stop() {
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        use brokk_bifrost_rust::graph_support::{
            RustImplHeaderOpen as Open, RustImplTraitHeader as H,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"mm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\none = []\n",
            ),
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); }\npub struct Item;\n#[cfg(feature = \"one\")]\nimpl Contract for Item { fn run(&self) {} }\n",
            ),
        ]);
        let member = definition(&analyzer, "mm.Contract.run");
        let file = member.source().clone();
        let key = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let facts = analyzer
                .canonical_rust_hierarchy_source_facts(&file, &|| true)
                .unwrap();
            (file.clone(), facts.items.impls[0].declaration.get())
        };
        let site = SourceLocationRequest {
            file,
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        let stops = |reasons: &[brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete]| {
            reasons
                .iter()
                .filter(|reason| {
                    matches!(
                        reason,
                        brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::ProofStopped { .. }
                    )
                })
                .count()
        };
        for (label, header, expected_stops) in [
            ("structural", H::Open(Open::Incomplete), 0),
            ("operational", H::Open(Open::Unavailable), 1),
        ] {
            let guard = analyzer.force_impl_headers_for_test([(key.clone(), header)]);
            // Every request carries the stop of the operational gap it read
            // or replayed, exactly once: the memo (if it serves the second
            // request) replays it, and nothing records it a second time.
            for request in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                analyzer.member_owner_selections(&member, CalleeTypeShape::ImplTrait, None, &site);
                assert_eq!(
                    stops(&scope.captured_read_incompleteness()),
                    expected_stops,
                    "{label} request {request}"
                );
            }
            drop(guard);
        }
    }

    /// An owner-selection request shares one header context between its family
    /// lookup and its owner pass: a residual impl (`impl Contract for u8` has no
    /// row) is resolved natively in both passes through one selected operation.
    #[test]
    fn an_owner_selection_request_opens_one_selected_operation() {
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"one\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); }\nimpl Contract for u8 { fn run(&self) {} }\n",
            ),
        ]);
        let member = definition(&analyzer, "one.Contract.run");
        let site = SourceLocationRequest {
            file: member.source().clone(),
            line: None,
            column: None,
            start_byte: None,
            end_byte: None,
        };
        crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test();
        analyzer.member_owner_selections(&member, CalleeTypeShape::ImplTrait, None, &site);
        let reads = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        let opens = brokk_bifrost_store::analyzer::store::resolution_operation::take_rust_selected_operation_opens_for_test();
        assert!(reads >= 1, "the residual header is read natively: {reads}");
        assert_eq!(opens, 1, "family and owner passes share one operation");
    }

    /// A definition answer that is `Complete` yet carries a typed execution
    /// cause (here a provider failure in the selected declaration lookup) is
    /// the operational gap with that cause, not a structural `Incomplete`; the
    /// reader then records its typed stop once, however many headers share it.
    #[test]
    fn a_complete_answer_with_an_execution_cause_is_an_operational_gap() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupEvidence, DefinitionLookupReason, DefinitionLookupStatus, cancelled,
        };
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause as Cause;
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            ProofStop, ProviderProofStop, QueryReadIncomplete,
        };
        use brokk_bifrost_resolution::resolution::ResolutionCompletion;
        use brokk_bifrost_rust::graph_support::{
            RustImplHeaderOpen as Open, RustImplTraitHeader as H,
        };
        use brokk_bifrost_rust::header_evidence::{HeaderGap, HeaderGapClass};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"ex\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub trait Run {}\n"),
        ]);
        let answer = |cause: Cause| {
            let mut outcome = cancelled("execution cause");
            outcome.status = DefinitionLookupStatus::Unavailable;
            outcome.incomplete_evidence = Some(DefinitionLookupEvidence {
                completion: ResolutionCompletion::Complete,
                reasons: vec![DefinitionLookupReason::Execution(cause)],
                snapshot_stops: Vec::new(),
                frozen_reasons: Vec::new(),
            });
            outcome
        };
        let classify = |cause| {
            crate::analyzer::rust::impl_trait_header::classify(&analyzer, answer(cause)).unwrap()
        };
        assert!(matches!(
            crate::analyzer::rust::impl_trait_header::classify(&analyzer, answer(Cause::Cancelled)),
            Err(brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled)
        ));
        assert_eq!(classify(Cause::Provider), H::Open(Open::Unavailable));
        assert_eq!(classify(Cause::Budget), H::Open(Open::BudgetExceeded));
        assert_eq!(classify(Cause::Snapshot), H::Open(Open::StaleSource));
        for header in [classify(Cause::Provider), classify(Cause::Budget)] {
            let H::Open(cause) = header else {
                unreachable!()
            };
            assert_eq!(HeaderGap { cause }.class(), HeaderGapClass::Operational);
        }
        // The one recorder records the typed stop once for two headers.
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let headers = [classify(Cause::Provider), classify(Cause::Provider)];
        crate::analyzer::rust::impl_trait_header::HeaderStopRecorder::default()
            .record(&analyzer, &headers);
        let stops = capture
            .captured_read_incompleteness()
            .into_iter()
            .filter_map(|reason| match reason {
                QueryReadIncomplete::ProofStopped { stop, .. } => Some(stop),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            stops,
            vec![ProofStop::Provider(
                ProviderProofStop::RustHierarchyEvidenceUnavailable
            )]
        );
    }

    /// Only a byte mismatch is a stale snapshot. An operation that failed to
    /// open on unchanged source is an unavailable header, and its one typed
    /// stop is the provider's (recorded once by the reader), never
    /// `snapshot_stale`.
    #[test]
    fn a_failed_open_on_unchanged_source_is_unavailable_not_stale() {
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            ProofStop, ProviderProofStop, QueryReadIncomplete,
        };
        use brokk_bifrost_rust::graph_support::{
            RustImplHeaderOpen as Open, RustImplTraitHeader as H,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"fo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Run {}\npub struct S;\nimpl Run for S {}\n",
            ),
        ]);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let keep_going = || true;
        let mut context = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
            &analyzer,
            &keep_going,
        );
        let run = |context: &mut dyn brokk_bifrost_rust::graph_support::HierarchyReadContext<'_>| {
            header_answers(&analyzer, context, "src/lib.rs")
        };
        crate::analyzer::rust::native_points::FORCED_SOURCE_SELECTION.with(|slot| {
            slot.set(Some(
                crate::analyzer::rust::native_points::SourceSelection::Unavailable,
            ))
        });
        let unavailable = run(&mut *context);
        crate::analyzer::rust::native_points::FORCED_SOURCE_SELECTION.with(|slot| {
            slot.set(Some(
                crate::analyzer::rust::native_points::SourceSelection::Mismatch,
            ))
        });
        let mismatch = run(&mut *context);
        crate::analyzer::rust::native_points::FORCED_SOURCE_SELECTION.with(|slot| slot.set(None));
        assert_eq!(unavailable[0].1, H::Open(Open::Unavailable));
        assert_eq!(mismatch[0].1, H::Open(Open::StaleSource));
        let stops: Vec<_> = capture
            .captured_read_incompleteness()
            .into_iter()
            .filter_map(|reason| match reason {
                QueryReadIncomplete::ProofStopped { stop, .. } => Some(stop),
                _ => None,
            })
            .collect();
        assert_eq!(
            stops
                .iter()
                .filter(|stop| **stop
                    == ProofStop::Provider(ProviderProofStop::RustHierarchyEvidenceUnavailable))
                .count(),
            1,
            "one provider stop for the failed open: {stops:?}"
        );
        assert_eq!(
            stops
                .iter()
                .filter(|stop| **stop == ProofStop::Snapshot("snapshot_stale"))
                .count(),
            1,
            "snapshot_stale only for the real mismatch: {stops:?}"
        );
    }

    /// The graph publishes its header reasons, and adds its endpoints, in a
    /// stable order: identical code and inputs give identical answers.
    #[test]
    fn graph_header_reasons_are_published_in_a_stable_order() {
        use crate::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        use brokk_bifrost_rust::graph_support::{
            RustImplHeaderOpen as Open, RustImplTraitHeader as H,
        };
        let mut files = vec![
            (
                "Cargo.toml".to_owned(),
                "[package]\nname = \"so\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned(),
            ),
            (
                "src/lib.rs".to_owned(),
                "pub trait Run { fn run(&self); }\nmod a;\nmod b;\nmod c;\nmod d;\n".to_owned(),
            ),
        ];
        for name in ["a", "b", "c", "d"] {
            files.push((
                format!("src/{name}.rs"),
                format!("use crate::Run;\npub struct T{name};\nimpl Run for T{name} {{ fn run(&self) {{}} }}\n"),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (_fixture, analyzer) = analyzer_with_files(&borrowed);
        let rust_files = analyzer
            .get_analyzed_files()
            .into_iter()
            .filter(|file| file.rel_path().to_string_lossy().ends_with(".rs"))
            .collect::<Vec<_>>();
        let mut forced = Vec::new();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        for (name, header) in [
            ("a", H::Open(Open::BudgetExceeded)),
            ("b", H::Open(Open::Incomplete)),
            ("c", H::Open(Open::BudgetExceeded)),
            ("d", H::Open(Open::Unavailable)),
        ] {
            let file = rust_files
                .iter()
                .find(|file| file.rel_path().ends_with(format!("{name}.rs")))
                .unwrap()
                .clone();
            let facts = analyzer
                .canonical_rust_hierarchy_source_facts(&file, &|| true)
                .unwrap();
            forced.push(((file, facts.items.impls[0].declaration.get()), header));
        }
        let guard = analyzer.force_impl_headers_for_test(forced);
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        let mut seen = Vec::new();
        for _ in 0..6 {
            let RustNativeWorkspaceGraphOutcome::Incomplete(graph) =
                build_rust_native_workspace_graph_for_files(&analyzer, &rust_files, 8, &token)
                    .expect("projection")
            else {
                panic!("unproved headers make the graph incomplete");
            };
            let reasons = match &graph.forward_completeness {
                brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness::Incomplete { reasons } => {
                    reasons.iter().map(|reason| reason.label()).collect::<Vec<_>>()
                }
                other => panic!("{other:?}"),
            };
            let nodes: Vec<_> = graph
                .nodes
                .iter()
                .map(|node| node.primary.fq_name())
                .collect();
            seen.push((reasons, nodes));
        }
        drop(guard);
        assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:#?}");
        let reasons = &seen[0].0;
        let position = |label: &str| reasons.iter().position(|reason| *reason == label);
        assert!(
            position("forward_resolution_incomplete") < position("time_budget"),
            "header reasons are sorted by label: {reasons:?}"
        );
    }

    #[test]
    fn facts_of_an_older_blob_never_attribute_a_same_length_header_rename() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_rust::graph_support::{
            RustFactSource, RustImplHeaderOpen as Open, RustImplTraitHeader as H,
        };
        let before = "pub trait Alpha { fn run(&self); }\n\
                      pub trait Omega { fn run(&self); }\n\
                      pub struct S;\n\
                      impl Alpha for S { fn run(&self) {} }\n";
        let after = before.replace("impl Alpha", "impl Omega");
        assert_eq!(before.len(), after.len());
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"race\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", before)
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let old = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let file = project.file("src/lib.rs");
        let old_facts = {
            let _scope = AnalyzerQueryScope::new(old);
            old.canonical_rust_hierarchy_source_facts(&file, &|| true)
                .unwrap()
        };
        let impls: Vec<_> = old_facts
            .items
            .impls
            .iter()
            .filter(|fact| fact.trait_type.is_some())
            .map(|fact| fact.declaration)
            .collect();
        assert_eq!(impls.len(), 1);
        file.write(&after).unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
        let new = resolve_analyzer::<RustAnalyzer>(updated.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(new);
        // The newer analyzer's own facts for the new blob describe the rename.
        let new_facts = new
            .canonical_rust_hierarchy_source_facts(&file, &|| true)
            .unwrap();
        let mut reader = new.hierarchy_read_context(&|| true);
        let current = reader.read(&file, new_facts.as_ref(), &impls).unwrap();
        let omega = definition(new, "race.Omega");
        assert_eq!(current, vec![H::Workspace(omega)], "control");
        // Facts of the older blob keep the same impl span, but the bytes under
        // it now name another trait: neither path may apply them.
        let stale = reader.read(&file, old_facts.as_ref(), &impls).unwrap();
        assert_eq!(stale, vec![H::Open(Open::StaleSource)]);
        let conditional = reader
            .cfg_conditional(&file, old_facts.as_ref(), &impls)
            .unwrap();
        assert_eq!(conditional.len(), impls.len(), "{conditional:?}");
        assert!(
            reader
                .cfg_conditional(&file, new_facts.as_ref(), &impls)
                .unwrap()
                .is_empty(),
            "control: the current facts' impl is not cfg-conditional"
        );
    }

    #[test]
    #[hardwon(
        "#20419: the legacy hierarchy resolver returned no trait for impl headers in a bin target whose root file is in a subdirectory"
    )]
    fn impl_headers_in_a_bin_target_rooted_in_a_subdirectory_resolve() {
        use brokk_bifrost_rust::hierarchy::{
            RustImplMemberTrait, RustMemberImplements, rust_impl_member_trait,
            rust_implicit_impl_callers_for_file, rust_member_implements_of,
        };
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"rgx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[[bin]]\nname = \"rgx\"\npath = \"app/main.rs\"\n",
            ),
            ("app/main.rs", "mod flags; fn main() {}"),
            (
                "app/flags/mod.rs",
                "pub trait Flag { fn name(&self) -> &'static str; } mod defs;",
            ),
            (
                "app/flags/defs.rs",
                "use crate::flags::Flag; struct Case; impl Flag for Case { fn name(&self) -> &'static str { \"case\" } }",
            ),
        ]);
        let member = definition(&analyzer, "rgx.flags.defs.Case.name");
        let flag = definition(&analyzer, "rgx.flags.Flag");
        assert_eq!(
            rust_impl_member_trait(&analyzer, &member).unwrap(),
            RustImplMemberTrait::Workspace(flag.clone())
        );
        assert!(matches!(
            rust_member_implements_of(&analyzer, &member).unwrap(),
            RustMemberImplements::Proven(_)
        ));
        let scope = AnalyzerQueryScope::new(&analyzer);
        let file = member.source().clone();
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let mut headers = analyzer.hierarchy_read_context(&|| true);
        let callers =
            rust_implicit_impl_callers_for_file(&analyzer, &mut *headers, scope.token(), &file)
                .unwrap();
        let [caller] = callers.as_slice() else {
            panic!("one impl method")
        };
        assert_eq!(
            caller.implements.as_ref().map(|unit| unit.identifier()),
            Some("name")
        );
        assert_eq!(caller.trait_header_open, None);
    }

    #[test]
    fn trait_member_implementations_report_unproved_spelled_headers_only() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"spelled\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Run { fn run(&self); }\npub struct A; pub struct B; pub struct C;\n\
             impl Run for A { fn run(&self) {} }\n\
             impl Missing for B { fn run(&self) {} }\n\
             impl Run for C { fn run(&self) {} }\n\
             mod inner { pub struct D; impl Run for D { fn run(&self) {} } }\n",
            ),
        ]);
        let run = definition(&analyzer, "spelled.Run.run");
        let found = trait_member_implementations_for_test(&analyzer, &run, &|owner| {
            Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]))
        })
        .unwrap()
        .unwrap();
        // `impl Missing` is unproved but not spelled as `Run`: no gap. `impl
        // Run for D` in a module without the import is an unresolved `Run`:
        // spelled as the trait, so it is a typed gap and not a silent drop.
        assert_eq!(
            found.implementations.len(),
            2,
            "{:?}",
            found.implementations
        );
        assert_eq!(found.header_gaps.len(), 1, "{:?}", found.header_gaps);
        assert_eq!(
            found.header_gaps[0].cause,
            brokk_bifrost_rust::graph_support::RustImplHeaderOpen::Unresolved
        );
    }

    #[test]
    fn multi_mounted_headers_are_open_in_owner_selection_and_trait_member_implementations() {
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"asymmetric\"\nversion = \"0.1.0\"\n[lib]\npath = \"src/lib.rs\"\n[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n",
            ),
            (
                "src/lib.rs",
                "pub trait Runner { fn run(&self); } #[path = \"shared.rs\"] pub mod lib_inner;",
            ),
            (
                "src/main.rs",
                "#[path = \"shared.rs\"] mod bin_inner; fn main() {}",
            ),
            (
                "src/shared.rs",
                "use super::Runner; pub struct Service; impl Runner for Service { fn run(&self) {} }",
            ),
        ]);
        let run = definition(&analyzer, "asymmetric.Runner.run");
        // Graph support: no anchor, and a row cannot name a mount either, so
        // neither mount's `Service.run` is claimed and the gap is typed.
        let found = trait_member_implementations_for_test(&analyzer, &run, &|owner| {
            Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]))
        })
        .unwrap()
        .unwrap();
        assert!(
            found.implementations.is_empty(),
            "{:?}",
            found.implementations
        );
        assert_eq!(
            found
                .header_gaps
                .iter()
                .map(|gap| gap.cause)
                .collect::<Vec<_>>(),
            vec![brokk_bifrost_rust::graph_support::RustImplHeaderOpen::MultiMounted]
        );
        // Owner selection: the same file's impl is never bound to the trait
        // through a row, so the enumeration is incomplete and lists no owner.
        let scope = AnalyzerQueryScope::new(&analyzer);
        let keep_going = || true;
        let mut context = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
            &analyzer,
            &keep_going,
        );
        let selection = brokk_bifrost_rust::hierarchy::rust_member_owner_selections(
            &analyzer,
            &mut *context,
            scope.token(),
            &run,
            &|owner, _| Ok(SpellingSet::complete(vec![owner.identifier().to_owned()])),
            &analyzer._retention_budget,
        )
        .unwrap()
        .expect("the trait member has a contract");
        assert!(!selection.complete);
        assert!(selection.owners.is_empty(), "{:?}", selection.owners);
    }

    #[test]
    fn trait_member_implementations_track_added_and_renamed_impls() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='tmi'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub trait Run { fn run(&self); } pub mod one; pub mod two;",
            )
            .file(
                "src/one.rs",
                "use crate::Run; pub struct One; impl Run for One { fn run(&self) {} }",
            )
            .file("src/two.rs", "pub struct Two;")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let snapshot = |analyzer: &RustAnalyzer| {
            crate::analyzer::rust::test_support::prepare_rust_for_test(analyzer);
            let member = definition(analyzer, "tmi.Run.run");
            format!(
                "{:?}",
                trait_member_implementations_for_test(analyzer, &member, &|owner| {
                    Ok(SpellingSet::complete(vec![
                        owner.identifier().to_owned(),
                        "Renamed".to_owned(),
                    ]))
                })
                .unwrap()
            )
        };
        let initial = snapshot(resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap());
        let two = project.file("src/two.rs");
        two.write(
            "use crate::Run as Renamed; pub struct Two; impl Renamed for Two { fn run(&self) {} }",
        )
        .unwrap();
        let added = workspace.update(&std::collections::BTreeSet::from([two.clone()]));
        let incremental = snapshot(resolve_analyzer::<RustAnalyzer>(added.analyzer()).unwrap());
        let fresh = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh.analyzer()).unwrap())
        );
        assert_ne!(initial, incremental, "the added impl must appear");
        // Rename the trait the impl names: the impl stops implementing it.
        two.write("pub struct Two; impl Run for Two { fn run(&self) {} }")
            .unwrap();
        let renamed = added.update(&std::collections::BTreeSet::from([two]));
        let incremental_rename =
            snapshot(resolve_analyzer::<RustAnalyzer>(renamed.analyzer()).unwrap());
        let fresh_rename = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental_rename,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh_rename.analyzer()).unwrap())
        );
        assert_ne!(incremental, incremental_rename);
    }

    #[test]
    fn bound_impls_of_a_many_impl_trait_need_no_header_read() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        let modules: String = (0..32).map(|i| format!("pub mod i{i};\n")).collect();
        let mut files = vec![
            (
                "Cargo.toml".to_owned(),
                "[package]\nname='g1_cost_32'\nversion='0.1.0'\nedition='2021'\n".to_owned(),
            ),
            (
                "src/lib.rs".to_owned(),
                format!("pub trait CostTrait {{ fn cost_method(&self); }}\n{modules}"),
            ),
        ];
        for i in 0..32 {
            files.push((
                format!("src/i{i}.rs"),
                format!("use crate::CostTrait; pub struct Item{i}; impl CostTrait for Item{i} {{ fn cost_method(&self) {{}} }}\n"),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (_fixture, analyzer) = analyzer_with_files(&borrowed);
        let member = definition(&analyzer, "g1_cost_32.CostTrait.cost_method");
        let reads = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test;
        reads();
        let family = analyzer.member_family(&member, None);
        assert_eq!(family.edges.len(), 32, "{family:?}");
        assert_eq!(
            reads(),
            0,
            "the family walk reads no header: every impl is bound"
        );
        let found = trait_member_implementations_for_test(&analyzer, &member, &|owner| {
            Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]))
        })
        .unwrap()
        .unwrap();
        assert_eq!(found.implementations.len(), 32);
        assert_eq!(reads(), 0, "trait-member implementations read no header");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let keep_going = || true;
        let mut context = brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
            &analyzer,
            &keep_going,
        );
        let selection = brokk_bifrost_rust::hierarchy::rust_member_owner_selections(
            &analyzer,
            &mut *context,
            scope.token(),
            &member,
            &|owner, _| Ok(SpellingSet::complete(vec![owner.identifier().to_owned()])),
            &analyzer._retention_budget,
        )
        .unwrap()
        .unwrap();
        assert_eq!(selection.owners.len(), 32);
        assert_eq!(reads(), 0, "owner selection reads no header");
        let impl_member = definition(&analyzer, "g1_cost_32.i0.Item0.cost_method");
        let _ = brokk_bifrost_rust::hierarchy::rust_member_family_of(
            &analyzer,
            scope.token(),
            &impl_member,
            &|owner, _| Ok(SpellingSet::complete(vec![owner.identifier().to_owned()])),
        )
        .unwrap();
        assert_eq!(
            reads(),
            0,
            "an impl member's owning trait comes from its row"
        );
    }

    #[test]
    fn a_pack_declared_trait_is_never_a_workspace_header() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogOptions, CompilerOptions, SemanticModelActivationEvidence,
            SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource,
            SessionPackSourceKind, SourceFormat, compile_source,
        };
        use brokk_bifrost_rust::graph_support::{RustFactSource, RustImplTraitHeader as H};
        let fixture = brokk_bifrost_analysis::test_support::AnalyzerFixture::new_for_language(
            Language::Rust,
            &[(
                "src/lib.rs",
                // The workspace has its own `CopySensitive`; the header names
                // the pack's through the `fixture` crate path.
                "pub trait CopySensitive {}\npub struct S;\nimpl fixture::CopySensitive for S {}\nimpl CopySensitive for S {}\n",
            )],
        );
        let (workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(&fixture.project_root());
        let pack = super::declaration_facts_pack::build(
            super::declaration_facts_pack::DeclarationFactsPack {
                pack_id: "test.header-pin",
                version: "1.0.0",
                producer_name: "test-only",
                language: "rust",
                ecosystem: "cargo",
                toolchains: serde_json::json!([]),
                completeness: "complete",
                shard_id: "test.header-pin.declarations",
                activation: serde_json::json!([
                    { "targets": ["test-only-5272"], "configurations": [] }
                ]),
                types: serde_json::json!([{
                    "id": "test.type.fixture.copy-sensitive",
                    "name": "fixture.CopySensitive",
                    "type_kind": "trait",
                    "visibility": "public",
                    "locator": {
                        "kind": "artifact",
                        "path": "test-only/traits.rs",
                        "symbol": "fixture.CopySensitive"
                    }
                }]),
                members: serde_json::json!([]),
            },
        );
        let model = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).expect("serialize the test-only trait pack"),
            &CompilerOptions::default(),
        )
        .expect("test-only trait pack compiles");
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &model,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:header-pin".into(),
                },
            )
            .unwrap();
        let (outcome, read) =
            brokk_bifrost_analysis::test_support::activate_semantic_model_fixture_with_read(
                workspace.analyzer(),
                &catalog,
                "test:header-pin",
                SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: Some("test-only-5272".into()),
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
            );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
        let _model_scope =
            AnalyzerQueryScope::with_semantic_model_activation_read(workspace.analyzer(), read);
        let mut reader = analyzer.hierarchy_read_context(&|| true);
        let answers = header_answers(&analyzer, &mut *reader, "src/lib.rs");
        let local = definition(&analyzer, "CopySensitive");
        assert_ne!(
            answers[0].1,
            H::Workspace(local.clone()),
            "a pack trait never reads as the workspace trait of the same name: {answers:?}"
        );
        assert!(
            !matches!(answers[0].1, H::Workspace(_)),
            "no pack-declared trait classifies Workspace: {answers:?}"
        );
        assert_eq!(answers[1].1, H::Workspace(local), "{answers:?}");
    }

    #[test]
    fn a_cfg_conditional_impl_is_never_attributed_through_a_row() {
        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider;
        use brokk_bifrost_rust::graph_support::RustImplHeaderOpen;
        use brokk_bifrost_rust::hierarchy::{RustImplMemberTrait, rust_impl_member_trait};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"cfgw\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\none = []\n",
            ),
            (
                "src/lib.rs",
                "pub mod a { pub trait Run { fn run(&self); } }\n\
                 pub mod b { pub trait Run { fn run(&self); } }\n\
                 #[cfg(feature = \"one\")] use a::Run;\n\
                 #[cfg(not(feature = \"one\"))] use b::Run;\n\
                 pub struct S;\n\
                 #[cfg(feature = \"one\")] impl Run for S { fn run(&self) {} }\n\
                 #[cfg(not(feature = \"one\"))] impl Run for S { fn run(&self) {} }\n",
            ),
        ]);
        let a_run = definition(&analyzer, "cfgw.a.Run.run");
        let b_run = definition(&analyzer, "cfgw.b.Run.run");
        let s_run = definition(&analyzer, "cfgw.S.run");
        let spell =
            |owner: &CodeUnit| Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]));
        // The disabled alternative names a::Run in a world where feature `one`
        // is off. No consumer may attribute S.run to a::Run: neither the
        // reverse implementations nor the family.
        let a_impls = trait_member_implementations_for_test(&analyzer, &a_run, &spell)
            .unwrap()
            .unwrap();
        assert!(a_impls.implementations.is_empty(), "{a_impls:?}");
        assert!(
            a_impls
                .header_gaps
                .iter()
                .all(|gap| gap.cause == RustImplHeaderOpen::Incomplete)
                && !a_impls.header_gaps.is_empty(),
            "the disabled impl is a typed gap: {a_impls:?}"
        );
        let a_family = analyzer.member_family(&a_run, None);
        assert!(
            !a_family
                .edges
                .iter()
                .any(|edge| edge.target == s_run || edge.owner == s_run),
            "{a_family:?}"
        );
        // The alternatives disagree about which trait S.run implements: open,
        // never either trait's Workspace.
        assert!(matches!(
            rust_impl_member_trait(&analyzer, &s_run).unwrap(),
            RustImplMemberTrait::Open(_)
        ));
        let b_impls = trait_member_implementations_for_test(&analyzer, &b_run, &spell)
            .unwrap()
            .unwrap();
        // The world's own alternative is conditional too: open, never a claim.
        assert!(b_impls.implementations.is_empty(), "{b_impls:?}");
        assert!(!b_impls.header_gaps.is_empty(), "{b_impls:?}");
    }

    #[test]
    fn headers_of_a_file_reachable_from_no_crate_root_are_open() {
        use brokk_bifrost_rust::graph_support::{RustFactSource, RustImplTraitHeader as H};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"unrooted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub trait Tr { fn t(&self); } pub struct X;"),
            (
                "src/orphan.rs",
                "use crate::Tr; pub struct Y; impl Tr for Y { fn t(&self) {} } impl Nothing for Y {}",
            ),
        ]);
        let mut reader = analyzer.hierarchy_read_context(&|| true);
        let answers = header_answers(&analyzer, &mut *reader, "src/orphan.rs");
        assert_eq!(answers.len(), 2);
        for (text, answer) in &answers {
            assert_eq!(
                *answer,
                H::Open(brokk_bifrost_rust::graph_support::RustImplHeaderOpen::Incomplete),
                "never Absent, never Workspace for an unrooted file: {text}"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn declaration_navigation_of_an_impl_associated_type_pins_its_header_operation_opens() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, resolve_navigation_batch_with_source,
        };
        use brokk_bifrost_analysis::navigation::NavigationOperation;
        use brokk_bifrost_store::analyzer::store::resolution_operation::take_nested_rust_selected_operation_opens_for_test;
        let source = "trait Runner { type Output; } struct Service; impl Runner for Service { type Output = i32; }";
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let file = definition(&analyzer, "Service").source().clone();
        let start = source.rfind("Output").unwrap();
        crate::analyzer::rust::native_points::reset_rust_definition_operation_open_count_for_test();
        take_nested_rust_selected_operation_opens_for_test();
        let outcomes = resolve_navigation_batch_with_source(
            &analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "Output".len()),
            }],
            file,
            std::sync::Arc::from(source),
            NavigationOperation::Declaration,
        );
        let outcome = &outcomes[0];
        // The hook cannot reach the batch's operation, so the reader opens
        // one of its own: pinned at one extra open (two in all), none of them
        // nested, and the navigation target is the trait's declaration.
        assert_eq!(
            outcome
                .targets
                .iter()
                .map(|target| target.code_unit.fq_name().to_string())
                .collect::<Vec<_>>(),
            vec!["Runner.Output".to_owned()]
        );
        assert_eq!(
            crate::analyzer::rust::native_points::rust_definition_operation_open_count_for_test(),
            2
        );
        assert_eq!(take_nested_rust_selected_operation_opens_for_test(), 0);
    }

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

    /// The members implementing `trait_member`, read with a fresh context that
    /// is never cancelled (tests have no request).
    pub(in crate::analyzer::rust::hierarchy) fn trait_member_implementations_for_test(
        analyzer: &RustAnalyzer,
        trait_member: &CodeUnit,
        trait_spellings: &dyn Fn(&CodeUnit) -> Result<SpellingSet, RustCargoRouteError>,
    ) -> brokk_bifrost_rust::graph_support::ReferenceContextResult<
        Option<brokk_bifrost_rust::graph_support::RustTraitMemberImplementations>,
    > {
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let mut headers = analyzer.hierarchy_read_context(&|| true);
        brokk_bifrost_rust::graph_support::rust_trait_member_implementations(
            analyzer,
            &mut *headers,
            trait_member,
            trait_spellings,
            &|_| true,
        )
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
    fn canonical_impl_member_owners_with_a_cfg_hidden_alternative_stay_open() {
        // One alternative's header is hidden by its cfg, so the native read of
        // that alternative is not a proof of anything. The member's trait is
        // open whether or not the visible alternative agrees with it.
        for second_module in ["source", "other"] {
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
            assert!(
                matches!(
                    brokk_bifrost_rust::hierarchy::rust_impl_member_trait(
                        &analyzer,
                        &definition(&analyzer, "local.Item.run")
                    )
                    .unwrap(),
                    brokk_bifrost_rust::hierarchy::RustImplMemberTrait::Open(_)
                ),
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
        // Both alternatives are cfg-conditional, so neither is attributed to
        // the trait: the answer lists no implementation and reports one typed
        // gap per alternative (the generated impl has no source site and is
        // not enumerated; negative impls never implement).
        let found = trait_member_implementations_for_test(
            &analyzer,
            &definition(&analyzer, "Contract.run"),
            &|owner| Ok(SpellingSet::complete(vec![owner.identifier().to_owned()])),
        )
        .unwrap()
        .unwrap();
        assert!(found.implementations.is_empty(), "{found:?}");
        assert_eq!(found.header_gaps.len(), 2, "{found:?}");
        assert!(
            found.header_gaps.iter().all(|gap| gap.cause
                == brokk_bifrost_rust::graph_support::RustImplHeaderOpen::Incomplete)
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
        let member = definition(&analyzer, "Contract.run");
        let implementation = definition(&analyzer, "Item.run");
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(analyzer.declarations(member.source()).contains(&member));
        std::fs::remove_file(member.source().abs_path()).unwrap();
        assert_eq!(
            trait_member_implementations_for_test(&analyzer, &member, &|owner| {
                Ok(SpellingSet::complete(vec![owner.identifier().to_owned()]))
            })
            .unwrap(),
            Some(
                brokk_bifrost_rust::graph_support::RustTraitMemberImplementations {
                    implementations: vec![],
                    gaps: vec![],
                    completion: brokk_bifrost_rust::graph_support::RustProofCompletion::Complete,
                    header_gaps: vec![brokk_bifrost_rust::graph_support::RustImplHeaderGap {
                        file: member.source().clone(),
                        start_byte: 47,
                        end_byte: 90,
                        cause: brokk_bifrost_rust::graph_support::RustImplHeaderOpen::Unavailable,
                    }],
                    census: None,
                }
            )
        );
        // The deleted source cannot be read: the bound impl's row is not
        // trusted without its cfg, so the impl is a typed Unavailable gap.
        assert!(scope.store_error().is_some());
        let _ = implementation;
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
    fn canonical_impl_member_owners_in_nested_macro_source_stay_open() {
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
        // An impl a macro expands to has no syntax node and no persisted
        // native site, so its header cannot be read natively: the member's
        // trait is open (never absent, never another trait).
        for name in ["Item.run", "Item.LIMIT"] {
            assert_eq!(
                brokk_bifrost_rust::hierarchy::rust_impl_member_trait(
                    &analyzer,
                    &definition(&analyzer, name)
                )
                .unwrap(),
                brokk_bifrost_rust::hierarchy::RustImplMemberTrait::Open(
                    brokk_bifrost_rust::graph_support::RustImplHeaderOpen::NoSyntaxSite
                ),
                "{name}"
            );
        }
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_impl_member_owners_in_embedded_trees_stay_open() {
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
        // The embedded tree's own `use` is a different trait than the
        // surrounding module's. Without a native site for the embedded impl
        // the header is open, never the surrounding module's trait.
        assert_eq!(
            brokk_bifrost_rust::hierarchy::rust_impl_member_trait(
                &analyzer,
                &definition(&analyzer, "surrounding.Item.run")
            )
            .unwrap(),
            brokk_bifrost_rust::hierarchy::RustImplMemberTrait::Open(
                brokk_bifrost_rust::graph_support::RustImplHeaderOpen::NoSyntaxSite
            )
        );
        assert!(scope.store_error().is_none());
    }
    #[test]
    fn canonical_impl_member_owner_survives_a_mid_query_delete_or_edit() {
        use brokk_bifrost_rust::graph_support::RustImplHeaderOpen;
        use brokk_bifrost_rust::hierarchy::{RustImplMemberTrait as T, rust_impl_member_trait};
        for mutation in ["delete", "edit"] {
            let (_fixture, analyzer) = analyzer_with_files(&[(
                "src/lib.rs",
                "trait Contract { fn run(&self); } trait Other { fn run(&self); } struct Item; impl Contract for Item { fn run(&self) {} }",
            )]);
            let member = definition(&analyzer, "Item.run");
            let contract = definition(&analyzer, "Contract");
            let scope = AnalyzerQueryScope::new(&analyzer);
            assert!(analyzer.declarations(member.source()).contains(&member));
            match mutation {
                "delete" => std::fs::remove_file(member.source().abs_path()).unwrap(),
                // The impl now names the other trait: bytes the facts do not describe.
                _ => std::fs::write(
                    member.source().abs_path(),
                    "trait Contract { fn run(&self); } trait Other { fn run(&self); } struct Item; impl Other for Item { fn run(&self) {} }",
                )
                .unwrap(),
            }
            let answer = rust_impl_member_trait(&analyzer, &member).unwrap();
            // Never a different trait and never an absence: a deleted file is
            // an operational Open that records the failed source read; an
            // edited file is typed stale (the tree is not the selected blob).
            match mutation {
                "delete" => {
                    assert_eq!(answer, T::Open(RustImplHeaderOpen::Unavailable));
                    assert!(scope.store_error().is_some());
                }
                _ => {
                    assert_eq!(answer, T::Open(RustImplHeaderOpen::StaleSource));
                    assert!(scope.store_error().is_none());
                }
            }
            assert_ne!(answer, T::Workspace(contract));
        }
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
        assert!(analyzer.get_direct_ancestors(&worker).open.contains(
            &HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
        ));
        assert!(!analyzer.get_direct_descendants(&runnable).open.is_empty());
        assert!(
            !analyzer
                .get_direct_descendants_within(&runnable, &scoped)
                .unwrap()
                .open
                .is_empty()
        );
        assert!(
            analyzer
                .get_direct_ancestors_within(&worker, &scoped)
                .unwrap()
                .open
                .contains(&HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated
                ))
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
        let fixture = crate::analyzer::rust::test_support::ready_analyzer_fixture(&[(
            "src/lib.rs",
            "trait Runnable {} struct Worker; impl Runnable for Worker {}",
        )]);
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
        assert!(provider.get_direct_ancestors(&worker).open.contains(
            &HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
        ));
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
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let (result, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || rust_member_implements_of(&analyzer, &member).unwrap(),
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
        // The re-export is a dependency through the inventory of imports and
        // re-exports naming the header's spelling, not a file read of its own.
        assert!(
            keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustModuleImportCandidateInventory,
                    ..
                }
            )),
            "{keys:?}"
        );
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
    fn forward_associated_type_never_pairs_a_mount_with_the_others_trait() {
        use brokk_bifrost_rust::graph_support::RustImplHeaderOpen;
        use brokk_bifrost_rust::hierarchy::{
            RustImplMemberTrait, RustMemberImplements, rust_impl_member_trait,
            rust_member_implements_of,
        };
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
        // `super::Runner` names the trait under the lib mount and nothing
        // under the bin mount. A path-level read cannot tell the mounts
        // apart, so neither mount gets the other's answer: both are open.
        for member in [&a, &b] {
            assert_eq!(
                rust_impl_member_trait(&analyzer, member).unwrap(),
                RustImplMemberTrait::Open(RustImplHeaderOpen::MultiMounted)
            );
            assert_eq!(
                rust_member_implements_of(&analyzer, member).unwrap(),
                RustMemberImplements::NotEnumerable(Vec::new())
            );
        }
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
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let result = rust_member_implements_of(&analyzer, &member).unwrap();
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
    fn forward_associated_type_in_a_multi_mounted_file_is_open() {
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
        let _scope = AnalyzerQueryScope::new(&analyzer);
        // Lost positive edges (follow-up: per-placement header resolution):
        // this test and forward_associated_type_never_pairs_a_mount_with_the_others_trait.
        for name in ["a.Service.Output", "b.Service.Output"] {
            let member = definition(&analyzer, name);
            assert_eq!(
                brokk_bifrost_rust::hierarchy::rust_impl_member_trait(&analyzer, &member).unwrap(),
                brokk_bifrost_rust::hierarchy::RustImplMemberTrait::Open(
                    brokk_bifrost_rust::graph_support::RustImplHeaderOpen::MultiMounted
                ),
                "{name}: neither mount receives the other's trait"
            );
            assert_eq!(
                rust_member_implements_of(&analyzer, &member).unwrap(),
                RustMemberImplements::NotEnumerable(Vec::new())
            );
        }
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
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let (edges, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                &analyzer,
                || {
                    brokk_bifrost_rust::hierarchy::rust_member_implements_of(
                        &analyzer,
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
        let family = rust_member_implements_of(&analyzer, &member).unwrap();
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
            selection_reason: None,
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
            rust_member_implements_of(&analyzer, &member).unwrap(),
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
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let unresolved = definition(&analyzer, "Service.Output");
        let inherent = definition(&analyzer, "Other.Value");
        assert_eq!(
            rust_member_implements_of(&analyzer, &unresolved).unwrap(),
            RustMemberImplements::NotEnumerable(Vec::new())
        );
        assert_eq!(
            rust_member_implements_of(&analyzer, &inherent).unwrap(),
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
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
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
        let ancestor_capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let ancestors = analyzer.get_direct_ancestors(&worker);
        assert!(
            !ancestor_capture.captured_read_incompleteness().is_empty(),
            "inventory incompleteness must be recorded for the ancestor query"
        );
        drop(ancestor_capture);
        assert!(!ancestors.open.is_empty(), "{ancestors:?}");
        assert!(
            ancestors.open.contains(&HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyTruncated
            )),
            "{ancestors:?}"
        );
        assert!(
            ancestors.open.contains(&HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::CoverageIncomplete
            )),
            "{ancestors:?}"
        );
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
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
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
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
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
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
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

    /// The read keys one residual-header read records, rendered for a diff.
    fn header_read_keys(analyzer: &RustAnalyzer, suffix: &str) -> Vec<String> {
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let _scope = AnalyzerQueryScope::new(analyzer);
        let file = analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path().ends_with(suffix))
            .expect("analyzed file");
        let facts = analyzer
            .canonical_rust_hierarchy_source_facts(&file, &|| true)
            .unwrap();
        let declarations: Vec<_> = facts
            .items
            .impls
            .iter()
            .filter(|fact| fact.trait_type.is_some())
            .map(|fact| fact.declaration)
            .collect();
        let mut reader = analyzer.hierarchy_read_context(&|| true);
        let (answers, ledger) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                analyzer,
                || reader.read(&file, facts.as_ref(), &declarations).unwrap(),
            );
        assert!(!answers.is_empty());
        let mut keys: Vec<String> = ledger.keys().iter().map(|key| format!("{key:?}")).collect();
        keys.sort();
        keys.dedup();
        keys
    }

    /// Edit one file of a workspace and compare, incremental against fresh:
    /// the family answers of `members`, and the reads one header read of
    /// `header_file` records. Returns the read keys that differ across the
    /// edit (what would invalidate a unit that consumed the header).
    fn header_edit_scenario(
        files: &[(&str, &str)],
        header_file: &str,
        edit_path: &str,
        edit_text: &str,
        members: &[&str],
    ) -> Vec<String> {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let mut project = crate::inline_project::InlineTestProject::with_language(Language::Rust);
        for (path, text) in files {
            project = project.file(*path, *text);
        }
        let project = project.build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let snapshot = |analyzer: &RustAnalyzer| {
            crate::analyzer::rust::test_support::prepare_rust_for_test(analyzer);
            members
                .iter()
                .map(|name| {
                    format!(
                        "{:?}",
                        analyzer.member_family(&definition(analyzer, name), None)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let before_analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let family_before = snapshot(before_analyzer);
        let keys_before = header_read_keys(before_analyzer, header_file);
        let edited = project.file(edit_path);
        edited.write(edit_text).unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([edited]));
        let incremental = resolve_analyzer::<RustAnalyzer>(updated.analyzer()).unwrap();
        let family_incremental = snapshot(incremental);
        let keys_after = header_read_keys(incremental, header_file);
        let fresh_workspace = project.certified_workspace_analyzer(Default::default());
        let fresh = resolve_analyzer::<RustAnalyzer>(fresh_workspace.analyzer()).unwrap();
        assert_eq!(family_incremental, snapshot(fresh), "fresh == incremental");
        assert_eq!(keys_after, header_read_keys(fresh, header_file));
        assert_ne!(
            family_before, family_incremental,
            "the edit changes a family"
        );
        // A unit that consumed the header before the edit is invalidated only
        // if a key it recorded (same question) now answers with a different
        // digest. A key that merely appears or disappears proves nothing: the
        // old unit would still verify against every key it holds.
        let question = |key: &str| {
            key.split(", identity:")
                .next()
                .and_then(|head| head.split(", digest:").next())
                .unwrap()
                .to_owned()
        };
        let mut invalidating: Vec<String> = keys_before
            .iter()
            .filter(|key| !keys_after.contains(key))
            .filter(|key| {
                keys_after
                    .iter()
                    .any(|after| question(after) == question(key))
            })
            .map(|key| question(key))
            .collect();
        invalidating.sort();
        invalidating.dedup();
        invalidating
    }

    const HOP_FILES: &[(&str, &str)] = &[
        (
            "Cargo.toml",
            "[package]\nname='hops'\nversion='0.1.0'\nedition='2021'\n",
        ),
        (
            "src/lib.rs",
            "pub trait First { fn run(&self); } pub trait Second { fn run(&self); } pub mod mid; pub mod outer; pub mod blanket; pub mod keep_a; pub mod keep_b;",
        ),
        ("src/mid.rs", "pub use crate::First as Mid;"),
        ("src/outer.rs", "pub use crate::mid::Mid as Runner;"),
        (
            "src/blanket.rs",
            "use crate::outer::Runner; impl<T> Runner for T { fn run(&self) {} }",
        ),
        // `Runner` stays a spelling of both traits whichever way the hop goes.
        ("src/keep_a.rs", "pub use crate::First as Runner;"),
        ("src/keep_b.rs", "pub use crate::Second as Runner;"),
    ];

    #[test]
    fn header_reads_track_a_multi_hop_reexport_retarget() {
        let differing = header_edit_scenario(
            HOP_FILES,
            "src/blanket.rs",
            "src/mid.rs",
            "pub use crate::Second as Mid;",
            &["First.run", "Second.run"]
                .map(|n| Box::leak(format!("hops.{n}").into_boxed_str()) as &str),
        );
        // Among the keys a unit that consumed this header holds, the edit
        // changes the Rust language scope (the point answer records no
        // per-file read of its own); a route derivation may move with it.
        assert!(
            differing.contains(&"Scope { languages: [Rust]".to_owned()),
            "{differing:?}: the inner hop"
        );
    }

    #[test]
    fn header_reads_track_a_reexported_module_in_a_qualified_header() {
        let differing = header_edit_scenario(
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='qual'\nversion='0.1.0'\nedition='2021'\n",
                ),
                (
                    "src/lib.rs",
                    "pub mod a; pub mod m1; pub mod m2; pub mod user;",
                ),
                ("src/a.rs", "pub use crate::m1 as b;"),
                ("src/m1.rs", "pub trait Tr { fn t(&self); }"),
                ("src/m2.rs", "pub trait Tr { fn t(&self); }"),
                (
                    "src/user.rs",
                    "use crate::a; impl<T> a::b::Tr for T { fn t(&self) {} }",
                ),
            ],
            "src/user.rs",
            "src/a.rs",
            "pub use crate::m2 as b;",
            &["qual.m1.Tr.t", "qual.m2.Tr.t"],
        );
        // Among the keys a unit that consumed this header holds, the edit
        // changes the Rust language scope (the point answer records no
        // per-file read of its own); a route derivation may move with it.
        assert!(
            differing.contains(&"Scope { languages: [Rust]".to_owned()),
            "{differing:?}: module b"
        );
    }

    #[test]
    fn header_reads_track_a_glob_reexport_on_the_route() {
        let differing = header_edit_scenario(
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='globs'\nversion='0.1.0'\nedition='2021'\n",
                ),
                (
                    "src/lib.rs",
                    "pub mod g; pub mod t; pub mod u; pub mod user;",
                ),
                ("src/g.rs", "pub struct Placeholder;"),
                ("src/t.rs", "pub trait Tr { fn t(&self); }"),
                ("src/u.rs", "pub trait Tr { fn t(&self); }"),
                (
                    "src/user.rs",
                    "use crate::g::*; use crate::u::Tr as Other; impl<T> Tr for T { fn t(&self) {} }",
                ),
            ],
            "src/user.rs",
            "src/g.rs",
            "pub use crate::t::*; pub struct Placeholder;",
            &["globs.t.Tr.t", "globs.u.Tr.t"],
        );
        // Among the keys a unit that consumed this header holds, the edit
        // changes the Rust language scope (the point answer records no
        // per-file read of its own); a route derivation may move with it.
        assert!(
            differing.contains(&"Scope { languages: [Rust]".to_owned()),
            "{differing:?}: the glob"
        );
    }

    #[test]
    fn the_rust_scope_key_is_recorded_only_for_residual_headers() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let scope_keys = |files: &[(&str, &str)], member: &str| -> Vec<String> {
            let mut project =
                crate::inline_project::InlineTestProject::with_language(Language::Rust);
            for (path, text) in files {
                project = project.file(*path, *text);
            }
            let project = project.build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
            let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            let _scope = AnalyzerQueryScope::new(analyzer);
            let member = definition(analyzer, member);
            let (_answer, ledger) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred(
                    analyzer,
                    || analyzer.member_family(&member, None),
                );
            ledger
                .keys()
                .iter()
                .map(|key| format!("{key:?}"))
                .filter(|key| key.starts_with("Scope"))
                .collect()
        };
        // Every impl bound by a row: a body-only edit elsewhere in Rust
        // leaves the request's reads valid (no language-wide key).
        let bound = scope_keys(
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='bound'\nversion='0.1.0'\nedition='2021'\n",
                ),
                (
                    "src/lib.rs",
                    "pub trait Tr { fn t(&self); } pub struct A; impl Tr for A { fn t(&self) {} }",
                ),
            ],
            "bound.Tr.t",
        );
        assert!(bound.is_empty(), "{bound:?}");
        // A residual (blanket) header: the language scope is recorded.
        let residual = scope_keys(HOP_FILES, "hops.First.run");
        assert_eq!(residual.len(), 1, "{residual:?}");
    }

    #[test]
    fn the_rust_scope_key_moves_with_a_body_edit_and_a_manifest_feature_edit() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='scope'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod other; pub fn f() {}")
            .file("src/other.rs", "pub fn g() {}")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let key = |workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer| {
            let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            format!("{:?}", analyzer.workspace_scope_read_key(&[Language::Rust]))
        };
        let initial = key(&workspace);
        let other = project.file("src/other.rs");
        other.write("pub fn g() { let _ = 1; }").unwrap();
        let body = workspace.update(&std::collections::BTreeSet::from([other]));
        let after_body = key(&body);
        let manifest = project.file("Cargo.toml");
        manifest
            .write("[package]\nname='scope'\nversion='0.1.0'\nedition='2021'\n[features]\none=[]\n")
            .unwrap();
        let featured = body.update(&std::collections::BTreeSet::from([manifest]));
        let after_manifest = key(&featured);
        // Cost and coverage of the coarse key: a body-only edit in an unrelated
        // Rust file moves it (so a unit that consumed a residual header is not
        // reused), and so does a manifest feature edit.
        assert_ne!(initial, after_body);
        assert_ne!(after_body, after_manifest);
    }

    #[test]
    fn residual_header_family_memo_tracks_reexport_retarget_and_new_impl() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='residual'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub trait First { fn run(&self); } pub trait Second { fn run(&self); } pub mod reexport; pub mod blanket; pub mod late;",
            )
            .file("src/reexport.rs", "pub use crate::First as Runner;")
            .file(
                "src/blanket.rs",
                "use crate::reexport::Runner; impl<T> Runner for T { fn run(&self) {} }",
            )
            .file("src/late.rs", "pub struct Placeholder;")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let snapshot = |analyzer: &RustAnalyzer| {
            crate::analyzer::rust::test_support::prepare_rust_for_test(analyzer);
            ["First.run", "Second.run"]
                .map(|name| {
                    let member = definition(analyzer, &format!("residual.{name}"));
                    format!("{:?}", analyzer.member_family(&member, None))
                })
                .join("\n")
        };
        let initial = snapshot(resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap());
        // Retarget the re-export: the header `Runner` now names `Second`, with
        // neither the impl file nor the trait files changing.
        let reexport = project.file("src/reexport.rs");
        reexport.write("pub use crate::Second as Runner;").unwrap();
        let retargeted = workspace.update(&std::collections::BTreeSet::from([reexport.clone()]));
        let incremental =
            snapshot(resolve_analyzer::<RustAnalyzer>(retargeted.analyzer()).unwrap());
        let fresh = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh.analyzer()).unwrap()),
            "retargeting the re-export"
        );
        assert_ne!(initial, incremental, "the retarget must change a family");
        // A new residual impl of the trait appears in a file nothing nominated
        // before.
        let late = project.file("src/late.rs");
        late.write("use crate::reexport::Runner; pub struct Placeholder; impl Runner for Placeholder { fn run(&self) {} }")
            .unwrap();
        let added = retargeted.update(&std::collections::BTreeSet::from([late]));
        let incremental_add = snapshot(resolve_analyzer::<RustAnalyzer>(added.analyzer()).unwrap());
        let fresh_add = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental_add,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh_add.analyzer()).unwrap()),
            "adding an impl"
        );
        assert_ne!(
            incremental, incremental_add,
            "the new impl must change a family"
        );
    }

    #[test]
    #[hardwon("#20333: alias-written blanket impl must invalidate a memoized family")]
    fn alias_blanket_family_memo_tracks_add_and_remove() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::usages::member_family::with_member_owner_selection_batch;
        use brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape;
        use brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='alias-family'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub trait Contract { fn run(&self); } pub mod blanket;",
            )
            .file("src/blanket.rs", "pub struct Placeholder;")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let snapshot = |analyzer: &RustAnalyzer| {
            crate::analyzer::rust::test_support::prepare_rust_for_test(analyzer);
            let member = definition(analyzer, "alias_family.Contract.run");
            let site = SourceLocationRequest {
                file: member.source().clone(),
                line: None,
                column: None,
                start_byte: None,
                end_byte: None,
            };
            with_member_owner_selection_batch(analyzer, &member, None, || {
                let first = analyzer.member_owner_selections(
                    &member,
                    CalleeTypeShape::DynTrait,
                    None,
                    &site,
                );
                let count = OWNER_SELECTION_FILLS.with(|v| v.get());
                let second = analyzer.member_owner_selections(
                    &member,
                    CalleeTypeShape::DynTrait,
                    None,
                    &site,
                );
                assert_eq!(
                    OWNER_SELECTION_FILLS.with(|v| v.get()),
                    count,
                    "second request must hit the family dependent memo"
                );
                assert_eq!(format!("{first:?}"), format!("{second:?}"));
                format!("{second:?}")
            })
        };
        let initial = snapshot(resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap());
        let file = project.file("src/blanket.rs");
        file.write("use crate::Contract as Renamed; impl<T> Renamed for T { fn run(&self) {} }")
            .unwrap();
        let added = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let incremental_add = snapshot(resolve_analyzer::<RustAnalyzer>(added.analyzer()).unwrap());
        let fresh_add = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental_add,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh_add.analyzer()).unwrap())
        );
        assert_ne!(
            initial, incremental_add,
            "adding the alias and blanket impl must change the family"
        );
        file.write("impl<T> Renamed for T { fn run(&self) {} }")
            .unwrap();
        let removed = added.update(&std::collections::BTreeSet::from([file]));
        let incremental_remove =
            snapshot(resolve_analyzer::<RustAnalyzer>(removed.analyzer()).unwrap());
        let fresh_remove = project.certified_workspace_analyzer(Default::default());
        assert_eq!(
            incremental_remove,
            snapshot(resolve_analyzer::<RustAnalyzer>(fresh_remove.analyzer()).unwrap())
        );
        assert_ne!(
            incremental_add, incremental_remove,
            "removing the alias must change the family"
        );
    }

    #[test]
    #[hardwon("#20333: alias-only macro invocation was omitted from reverse trait candidates")]
    fn alias_only_macro_is_a_reverse_trait_candidate() {
        use brokk_bifrost_rust::graph_support::{RustFactSource, impl_files_of_trait_proof};
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); } mod macro_case;",
            ),
            (
                "src/macro_case.rs",
                "use crate::Contract as Renamed; m!(Renamed, Subject);",
            ),
        ]);
        let owner = definition(&analyzer, "Contract");
        assert!(
            analyzer
                .rust_unresolved_trait_impl_files("Renamed")
                .unwrap()
                .is_empty()
        );
        let original = impl_files_of_trait_proof(
            &analyzer,
            &owner,
            &SpellingSet::complete(vec!["Contract".into()]),
        )
        .unwrap();
        let aliases = impl_files_of_trait_proof(
            &analyzer,
            &owner,
            &SpellingSet::complete(vec!["Contract".into(), "Renamed".into()]),
        )
        .unwrap();
        assert!(
            !original
                .value
                .iter()
                .any(|file| file.to_string().ends_with("macro_case.rs")),
            "{original:?}"
        );
        assert!(
            aliases
                .value
                .iter()
                .any(|file| file.to_string().ends_with("macro_case.rs")),
            "{aliases:?}"
        );
    }

    #[test]
    fn unavailable_trait_spellings_open_family_and_query_own_name() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } impl<T> Contract for T { fn run(&self) {} }",
        )]);
        let member = definition(&analyzer, "Contract.run");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let (result, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                let keep_going = || true;
                let mut context =
                    brokk_bifrost_rust::graph_support::RustFactSource::hierarchy_read_context(
                        &analyzer,
                        &keep_going,
                    );
                brokk_bifrost_rust::hierarchy::rust_member_family_and_setup_of_while(
                    &analyzer,
                    &mut *context,
                    scope.token(),
                    &member,
                    &|_, _| Err(RustCargoRouteError::Unavailable),
                )
            });
        let (family, unavailable) = result.unwrap();
        assert!(
            unavailable,
            "the unavailable spelling census must be reported"
        );
        assert!(
            matches!(family, RustMemberFamily::NotEnumerable { .. }),
            "{family:?}"
        );
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustUnresolvedTraitImplInventory,
                    ..
                }
            )),
            "the own-name unresolved inventory must run"
        );
    }

    #[test]
    #[hardwon("#20333: an unresolved alias-written impl must leave the trait family open")]
    fn unresolved_alias_impl_keeps_family_incomplete() {
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); } pub mod aliases; pub mod impls;",
            ),
            ("src/aliases.rs", "use crate::Contract as Renamed;"),
            (
                "src/impls.rs",
                "pub struct Item; impl Renamed for Item { fn run(&self) {} }",
            ),
        ]);
        let owner = definition(&analyzer, "Contract");
        assert!(
            analyzer
                .workspace_trait_spellings(&owner)
                .unwrap()
                .iter()
                .any(|name| name == "Renamed")
        );
        assert!(
            !analyzer
                .rust_unresolved_trait_impl_files("Renamed")
                .unwrap()
                .is_empty(),
            "the impl must be nominated by its unresolved alias"
        );
        let member = definition(&analyzer, "Contract.run");
        let answer = analyzer.member_family(&member, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon("#20333: a refused source cannot certify a partial alias inventory")]
    fn refused_source_keeps_alias_inventory_and_family_open() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
        use brokk_bifrost_analysis::analyzer::store::rust_inventory::RustInventoryRows;
        let refused = format!("//{}\npub struct Refused;", "x".repeat(16_100));
        let (_fixture, analyzer) = analyzer_with_files(&[
            (
                "src/lib.rs",
                "pub trait Contract { fn run(&self); } use crate::Contract as Renamed; pub mod refused;",
            ),
            ("src/refused.rs", &refused),
        ]);
        let question = LookupQuestion::Name {
            language: Some(Language::Rust),
            name: "Contract".into(),
        };
        let (result, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                analyzer.recorded_rust_inventory_question_with_completeness(
                    LookupKind::RustModuleImportCandidateInventory,
                    question,
                )
            });
        let (rows, complete) = result.unwrap();
        assert!(
            matches!(rows, RustInventoryRows::ImportCandidates { ref aliases, .. } if aliases.iter().any(|alias| alias == "Renamed")),
            "the partial inventory must retain the alias"
        );
        assert!(
            !complete,
            "the refused source must make the inventory incomplete"
        );
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustModuleImportCandidateInventory,
                    ..
                }
            )),
            "the inventory receipt must survive the gap"
        );
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let (adapter, adapter_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
                analyzer.rust_module_import_candidate_aliases("Contract")
            });
        assert!(matches!(adapter, Err(RustCargoRouteError::Unavailable)));
        assert!(
            adapter_reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::RustModuleImportCandidateInventory,
                    ..
                }
            )),
            "the unavailable adapter must retain the lookup receipt"
        );
        let member = definition(&analyzer, "Contract.run");
        let answer = analyzer.member_family(&member, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon("#20333: a cancelled spelling census must stop before another inventory read")]
    fn spelling_census_cancels_between_inventory_reads() {
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey, ReadLedger};
        use std::sync::Arc;
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "pub trait Contract { fn run(&self); } use crate::Contract as First; use First as Second;",
        )]);
        let member = definition(&analyzer, "Contract.run");
        for (kind, use_builder) in [
            (LookupKind::RustModuleImportCandidateInventory, true),
            (LookupKind::RustUnresolvedTraitImplInventory, false),
        ] {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
            let count = || {
                ledger.keys().iter().filter(|key| matches!(key, ReadKey::Lookup { kind: actual, .. } if *actual == kind)).count()
            };
            let result = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                &analyzer,
                scope.token(),
                &member,
                &|owner, keep_going| {
                    if use_builder {
                        analyzer.workspace_trait_spellings_while(owner, keep_going)
                    } else {
                        Ok(SpellingSet::complete(vec!["First".into(), "Second".into()]))
                    }
                },
                &|| count() == 0,
            );
            assert!(
                matches!(result, Err(RustCargoRouteError::Cancelled)),
                "{kind:?}: {result:?}"
            );
            assert_eq!(
                count(),
                1,
                "{kind:?}: cancellation must stop after the first read"
            );
        }
    }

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
            (
                "src/lib.rs",
                "pub mod contracts;\npub mod person;\npub mod robot;\n",
            ),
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
            &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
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
        for (kind, expected, reason) in [
            // The injected store fault also reaches the native header read of
            // the trait's own file, so that impl is open rather than resolved:
            // an operational gap, so the family reason is the provider's.
            (
                LookupKind::RustBoundTraitImplInventory,
                Vec::new(),
                MemberFamilyReason::ProviderUnavailable,
            ),
            (
                LookupKind::RustMacroExpansionInventory,
                vec![first.clone(), last.clone()],
                MemberFamilyReason::HierarchyTruncated,
            ),
            (
                LookupKind::RustUnresolvedTraitImplInventory,
                vec![first.clone(), last.clone()],
                MemberFamilyReason::HierarchyTruncated,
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
            assert_eq!(answer.reason, Some(reason), "{kind:?}");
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
        // The injected store fault reaches the native header reads too, so the
        // residual impls are open and no edge is established from them; the
        // fault stays recorded beside the empty list.
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            Vec::<String>::new()
        );
        // The fault reaches the header reads as an operational gap.
        assert_eq!(answer.reason, Some(MemberFamilyReason::ProviderUnavailable));
        assert!(
            scope.store_error().is_some(),
            "the injected fault is recorded"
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
                    &|owner, keep_going| {
                        analyzer.workspace_trait_spellings_while(owner, keep_going)
                    },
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
                            &|owner, keep_going| {
                                analyzer.workspace_trait_spellings_while(owner, keep_going)
                            },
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
                &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
                &|| true,
            );
            assert!(warm.is_ok(), "{warm:?}");
            let checks = std::cell::Cell::new(0usize);
            let complete = brokk_bifrost_rust::hierarchy::rust_member_family_of_while(
                &analyzer,
                scope.token(),
                &member,
                &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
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
                &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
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
    #[hardwon("#20992: inherent member queries walked unrelated trait-impl headers")]
    fn inherent_member_skips_unrelated_open_trait_headers() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn valid(&self); } struct Item; struct Other; \
             impl Item { fn inherent(&self) {} } \
             impl Contract for Item { fn valid(&self) {} } \
             impl Missing for Other { fn unresolved(&self) {} }",
        )]);
        let inherent = definition(&analyzer, "Item.inherent");
        let missing = CodeUnit::new(
            inherent.source().clone(),
            inherent.kind(),
            inherent.package_name(),
            "Item.missing",
        );
        assert!(is_rust_trait_impl_member_declaration(&analyzer, &missing).is_err());
        assert_ne!(
            analyzer.member_family(&missing, None).outcome,
            MemberFamilyOutcome::NoFamily
        );
        let _ = crate::analyzer::rust::impl_trait_header::take_header_reads_for_test();
        let answer = analyzer.member_family(&inherent, None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::NoFamily, "{answer:?}");
        assert_eq!(answer.reason, Some(MemberFamilyReason::NotAMethod));
        assert_eq!(
            crate::analyzer::rust::impl_trait_header::take_header_reads_for_test(),
            0
        );

        let unresolved = definition(&analyzer, "Other.unresolved");
        let answer = analyzer.member_family(&unresolved, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert!(crate::analyzer::rust::impl_trait_header::take_header_reads_for_test() > 0);
    }

    #[test]
    #[hardwon("#20992: unrelated header stops made inherent member families incomplete")]
    fn inherent_member_avoids_a_walk_that_captures_incompleteness() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
        use brokk_bifrost_core::hash::HashSet;
        use brokk_bifrost_rust::graph_support::{
            HierarchyReadContext, RustImplTraitHeader, UnavailableHierarchyContext,
        };
        use brokk_bifrost_rust::header_evidence::HeaderGap;
        use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;

        struct StoppingHeaders<'a> {
            analyzer: &'a RustAnalyzer,
            inner: UnavailableHierarchyContext<'a>,
            reads: usize,
        }
        impl<'a> HierarchyReadContext<'a> for StoppingHeaders<'a> {
            fn keep_going(&self) -> &'a (dyn Fn() -> bool + 'a) {
                self.inner.keep_going()
            }
            fn operational_gap(&self) -> Option<HeaderGap> {
                None
            }
            fn cfg_conditional(
                &mut self,
                file: &ProjectFile,
                facts: &RustHierarchySourceFacts,
                ids: &[SourceDeclarationId],
            ) -> Result<HashSet<SourceDeclarationId>, RustCargoRouteError> {
                self.inner.cfg_conditional(file, facts, ids)
            }
            fn read(
                &mut self,
                file: &ProjectFile,
                facts: &RustHierarchySourceFacts,
                ids: &[SourceDeclarationId],
            ) -> Result<Vec<RustImplTraitHeader>, RustCargoRouteError> {
                self.reads += 1;
                self.analyzer.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                        file.clone(),
                    ),
                );
                self.inner.read(file, facts, ids)
            }
        }
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; impl Item { fn inherent(&self) {} } impl Contract for Item { fn run(&self) {} }",
        )]);
        let inherent = definition(&analyzer, "Item.inherent");
        let keep_going = || true;
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let mut headers = StoppingHeaders {
                analyzer: &analyzer,
                inner: UnavailableHierarchyContext(&keep_going),
                reads: 0,
            };
            let walk = brokk_bifrost_rust::hierarchy::rust_member_family_and_setup_of_while(
                &analyzer,
                &mut headers,
                scope.token(),
                &inherent,
                &|owner, go| analyzer.workspace_trait_spellings_while(owner, go),
            )
            .unwrap();
            assert!(matches!(walk.0, RustMemberFamily::NotTracked));
            assert!(headers.reads > 0);
            assert!(!scope.captured_read_incompleteness().is_empty());
        }
        let mut headers = StoppingHeaders {
            analyzer: &analyzer,
            inner: UnavailableHierarchyContext(&keep_going),
            reads: 0,
        };
        let answer = rust_member_family_in(&analyzer, &inherent, None, &mut headers);
        assert_eq!(answer.outcome, MemberFamilyOutcome::NoFamily, "{answer:?}");
        assert_eq!(answer.reason, Some(MemberFamilyReason::NotAMethod));
        assert_eq!(headers.reads, 0);
    }

    #[test]
    fn trait_family_guard_keeps_trait_members_and_checks_nested_publication() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; \
             impl Contract for Item { fn run(&self) { fn nested() {} nested(); } }",
        )]);
        for name in ["Contract.run", "Item.run"] {
            let answer = analyzer.member_family(&definition(&analyzer, name), None);
            assert!(answer.is_proven(), "{name}: {answer:?}");
        }
        let trait_member = definition(&analyzer, "Contract.run");
        assert!(matches!(
            is_rust_trait_impl_member_declaration(&analyzer, &trait_member),
            Ok(false)
        ));
        let parent = analyzer.parent_of(&trait_member).unwrap();
        assert!(matches!(
            is_rust_trait_declaration(&analyzer, &parent),
            Ok(true)
        ));
        let answer = analyzer.member_family(&trait_member, None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::Proven);
        assert_eq!(answer.reason, None);
        assert_eq!(
            established_family_edges(&answer, MethodFamilyRelation::ImplementedBy),
            vec!["impl Contract for Item::fn run(&self) { ... }".to_string()]
        );
        assert!(analyzer.get_definitions("Item.run.nested").is_empty());
        let run = definition(&analyzer, "Item.run");
        let properties = analyzer
            .declaration_source_properties(run.source(), &|| true)
            .unwrap();
        assert!(
            properties
                .keys()
                .all(|key| key.as_unit().terminal_name() != "nested")
        );
        // The conservative Ok(true) guard for a nested function applies if a
        // future analyzer publishes a declaration for it.
    }

    #[test]
    fn absent_source_during_associated_guard_is_incomplete() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        let (fixture, analyzer) =
            analyzer_with_files(&[("src/lib.rs", "struct Item; impl Item { fn run(&self) {} }")]);
        let actual = definition(&analyzer, "Item.run");
        let absent = CodeUnit::new(
            ProjectFile::new(fixture.project_root(), "src/absent.rs"),
            actual.kind(),
            "",
            "absent",
        );
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(is_rust_trait_impl_member_declaration(&analyzer, &absent).is_err());
        assert!(!capture.captured_read_incompleteness().is_empty());
        let answer = analyzer.member_family(&absent, None);
        assert_eq!(
            answer.outcome,
            MemberFamilyOutcome::Incomplete,
            "{answer:?}"
        );
        assert_eq!(answer.reason, Some(MemberFamilyReason::HierarchyTruncated));
    }

    #[test]
    #[hardwon(
        "#20992: an inherent member's negative family must invalidate when it becomes a trait member"
    )]
    fn inherent_family_negative_invalidates_after_trait_impl_edit() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='member_edit'\nversion='0.1.0'\nedition='2021'\n")
            .file("src/lib.rs", "pub trait Contract { fn run(&self); } pub struct Item; impl Item { pub fn run(&self) {} }")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let before = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        crate::analyzer::rust::test_support::prepare_rust_for_test(before);
        let answer = before.member_family(&definition(before, "member_edit.Item.run"), None);
        assert_eq!(answer.outcome, MemberFamilyOutcome::NoFamily, "{answer:?}");
        assert_eq!(answer.reason, Some(MemberFamilyReason::NotAMethod));
        let file = project.file("src/lib.rs");
        file.write("pub trait Contract { fn run(&self); } pub struct Item; impl Contract for Item { fn run(&self) {} }").unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([file]));
        let after = resolve_analyzer::<RustAnalyzer>(updated.analyzer()).unwrap();
        crate::analyzer::rust::test_support::prepare_rust_for_test(after);
        let answer = after.member_family(&definition(after, "member_edit.Item.run"), None);
        assert!(answer.is_proven(), "{answer:?}");
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.relation == MethodFamilyRelation::Implements)
        );
    }

    #[test]
    fn macro_generated_trait_impl_guard_or_walk_excludes_the_member() {
        let (_fixture, analyzer) = analyzer_with_files(&[(
            "src/lib.rs",
            "trait Contract { fn run(&self); } struct Item; \
             macro_rules! keep { ($($item:item)*) => { $($item)* }; } \
             keep! { impl Contract for Item { fn run(&self) {} } }",
        )]);
        let member = definition(&analyzer, "Item.run");
        let associated = (|| {
            if let Some(parent) = analyzer.parent_of(&member)
                && brokk_bifrost_rust::graph_support::is_trait_owner(&analyzer, &parent)?
            {
                return Ok(true);
            }
            is_rust_trait_impl_member_declaration(&analyzer, &member)
        })();
        let scope = AnalyzerQueryScope::new(&analyzer);
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let mut headers = analyzer.hierarchy_read_context(&|| true);
        let walk = brokk_bifrost_rust::hierarchy::rust_member_family_and_setup_of_while(
            &analyzer,
            &mut *headers,
            scope.token(),
            &member,
            &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going),
        )
        .unwrap();
        assert!(
            matches!(associated, Ok(true)) || matches!(walk.0, RustMemberFamily::NotTracked),
            "guard={associated:?} walk={walk:?}"
        );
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
            let item = definition(&analyzer, "Item");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), &item, &|| true).unwrap();
            let boundary = brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                brokk_bifrost_rust::graph_support::RustGeneratedSurfaceReason::UnexpandedImplBoundary,
            );
            match proof.completion {
                brokk_bifrost_rust::graph_support::RustProofCompletion::Open { first, rest } => {
                    assert!(first == boundary || rest.contains(&boundary))
                }
                _ => panic!("expected open ancestor proof"),
            }
            assert!(proof.value.value.is_empty());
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
    fn assert_generated_type_ancestors(attribute: &str, expected_generated: bool) {
        use brokk_bifrost_rust::graph_support::{
            RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        let source =
            format!("pub trait Trait {{}}\n{attribute} pub struct X;\nimpl Trait for X {{}}\n");
        let (_fixture, analyzer) =
            analyzer_with_files(&[("src/lib.rs", "pub mod cls;"), ("src/cls.rs", &source)]);
        let x = definition(&analyzer, "cls.X");
        let known = definition(&analyzer, "cls.Trait");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let proof = rust_direct_ancestors_answer(&analyzer, scope.token(), &x, &|| true).unwrap();
        let RustProofCompletion::Open { first, rest } = proof.completion else {
            panic!("{attribute}: expected an open proof");
        };
        let mut causes = vec![first];
        causes.extend(rest);
        causes.sort();
        let mut expected = vec![RustProofCause::GeneratedSurface(
            RustGeneratedSurfaceReason::UnexpandedImplBoundary,
        )];
        if expected_generated {
            expected.push(RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::GeneratedSurface,
            ));
        }
        expected.sort();
        assert_eq!(causes, expected, "{attribute}");
        let answer = analyzer.get_direct_ancestors(&x);
        assert!(!answer.open.is_empty(), "{attribute}: {answer:?}");
        assert!(answer.edges.contains(&known), "{attribute}: {answer:?}");
    }

    #[test]
    #[hardwon("#21121: custom derive may add a trait implementation")]
    fn custom_derive_opens_ancestors() {
        assert_generated_type_ancestors("#[derive(Custom)]", true);
    }

    #[test]
    #[hardwon("#21121: type attribute macro may add a trait implementation")]
    fn type_attribute_opens_ancestors() {
        assert_generated_type_ancestors("#[custom_attribute]", true);
    }

    #[test]
    #[hardwon("#21121: cfg_attr may add a custom derive")]
    fn conditional_derive_opens_ancestors() {
        assert_generated_type_ancestors("#[cfg_attr(feature = \"extra\", derive(Custom))]", true);
    }

    #[test]
    #[hardwon("#21121: built-in-only derives retain known ancestors")]
    fn builtin_derives_keep_known_ancestors() {
        assert_generated_type_ancestors("#[derive(Clone, Debug)]", false);
    }

    #[test]
    #[hardwon("#21121: an ordinary type retains known ancestors")]
    fn ordinary_type_keeps_known_ancestors() {
        assert_generated_type_ancestors("", false);
    }

    #[test]
    #[hardwon("#21106: a macro_rules-generated impl left a struct's ancestors wrong-Complete")]
    fn macro_generated_impl_opens_type_ancestors() {
        use brokk_bifrost_rust::graph_support::{
            RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        let source = r#"
            pub trait Known {}
            pub trait Generated {}
            pub struct Subject;
            pub type Alias = Subject;
            impl Known for Subject {}
            macro_rules! emit { () => { impl Generated for Subject {} } }
            emit!();
        "#;
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let subject = definition(&analyzer, "Subject");
        let alias = definition(&analyzer, "Alias");
        let known = definition(&analyzer, "Known");
        let scope = AnalyzerQueryScope::new(&analyzer);
        for unit in [&subject, &alias] {
            let proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), unit, &|| true).unwrap();
            let RustProofCompletion::Open { first, rest } = proof.completion else {
                panic!("expected open proof for {unit:?}");
            };
            let boundary = RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::UnexpandedImplBoundary,
            );
            assert!(first == boundary || rest.contains(&boundary));
            let answer = analyzer.get_direct_ancestors(unit);
            assert!(
                answer.open.contains(&HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::CoverageIncomplete,
                )),
                "{answer:?}"
            );
        }
        let answer = analyzer.get_direct_ancestors(&subject);
        assert!(answer.edges.contains(&known), "{answer:?}");
        let trait_answer = analyzer.get_direct_ancestors(&known);
        assert!(trait_answer.open.is_empty(), "{trait_answer:?}");
    }

    #[test]
    #[hardwon("#21121: a generated union can gain a workspace trait implementation")]
    fn generated_and_plain_union_ancestors_stay_open() {
        use brokk_bifrost_rust::graph_support::{
            RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        use brokk_bifrost_rust::hierarchy::{rust_direct_ancestors, rust_direct_ancestors_answer};
        for attribute in ["#[derive(Custom)]", ""] {
            let source = format!(
                "pub trait Trait {{}} {attribute} pub union X {{ value: u32 }} impl Trait for X {{}}"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", &source)]);
            let unit = definition(&analyzer, "X");
            let known = definition(&analyzer, "Trait");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), &unit, &|| true).unwrap();
            assert!(
                matches!(
                    proof.completion,
                    RustProofCompletion::Open {
                        first: RustProofCause::UnsupportedUnionRoot,
                        ..
                    }
                ),
                "{attribute}: {proof:?}"
            );
            assert!(proof.value.value.contains(&known), "{attribute}: {proof:?}");
            let RustProofCompletion::Open { rest, .. } = &proof.completion else {
                unreachable!()
            };
            assert_eq!(
                rest.contains(&RustProofCause::GeneratedSurface(
                    RustGeneratedSurfaceReason::GeneratedSurface
                )),
                !attribute.is_empty(),
                "{attribute}: {proof:?}"
            );
            assert!(rust_direct_ancestors(&analyzer, scope.token(), &unit, &|| true).is_err());
            let answer = analyzer.get_direct_ancestors(&unit);
            assert!(!answer.open.is_empty(), "{attribute}: {answer:?}");
            assert!(answer.edges.contains(&known), "{attribute}: {answer:?}");
        }
    }

    #[test]
    #[hardwon("#21121: union alias chains cannot be reported complete without their trait")]
    fn union_alias_chain_cannot_hide_trait_ancestor() {
        let source =
            "trait Trait {} union U { value: u32 } type A = U; type B = A; impl Trait for B {}";
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let unit = definition(&analyzer, "U");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let proof =
            rust_direct_ancestors_answer(&analyzer, scope.token(), &unit, &|| true).unwrap();
        assert!(
            matches!(
                proof.completion,
                brokk_bifrost_rust::graph_support::RustProofCompletion::Open {
                    first: brokk_bifrost_rust::graph_support::RustProofCause::UnsupportedUnionRoot,
                    ..
                }
            ),
            "{proof:?}"
        );
        let answer = analyzer.get_direct_ancestors(&unit);
        assert!(!answer.open.is_empty(), "{answer:?}");
    }

    #[test]
    #[hardwon("#21121: a union alternative keeps mixed-kind ancestors open")]
    fn mixed_struct_union_alternatives_open_ancestors() {
        use brokk_bifrost_rust::graph_support::{RustProofCause, RustProofCompletion};
        use brokk_bifrost_rust::hierarchy::rust_direct_ancestors_answer;
        let source = "#[cfg(feature = \"one\")] struct X; #[cfg(not(feature = \"one\"))] union X { value: u32 }";
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let unit = definition(&analyzer, "X");
        let properties = analyzer
            .declaration_source_properties(unit.source(), &|| true)
            .unwrap();
        assert_eq!(
            properties
                .get(&unit.physical_declaration_key())
                .unwrap()
                .len(),
            2
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        let proof =
            rust_direct_ancestors_answer(&analyzer, scope.token(), &unit, &|| true).unwrap();
        assert!(
            matches!(
                &proof.completion,
                RustProofCompletion::Open {
                    first: RustProofCause::UnsupportedUnionRoot,
                    rest
                } if rest.contains(&RustProofCause::GeneratedSurface(
                    brokk_bifrost_rust::graph_support::RustGeneratedSurfaceReason::AmbiguousDeclarationKind
                ))
            ),
            "{proof:?}"
        );
        assert!(!analyzer.get_direct_ancestors(&unit).open.is_empty());
    }

    #[test]
    #[hardwon("#21121: struct and enum cfg alternatives have ambiguous ancestor eligibility")]
    fn mixed_struct_enum_alternatives_open_ancestors() {
        use brokk_bifrost_rust::graph_support::{
            RustGeneratedSurfaceReason, RustProofCause, RustProofCompletion,
        };
        let source =
            "#[cfg(feature = \"one\")] struct X; #[cfg(not(feature = \"one\"))] enum X { V }";
        let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", source)]);
        let x = definition(&analyzer, "X");
        let properties = analyzer
            .declaration_source_properties(x.source(), &|| true)
            .unwrap();
        let rows = properties.get(&x.physical_declaration_key()).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| !row.generated_surface));
        let scope = AnalyzerQueryScope::new(&analyzer);
        let proof = rust_direct_ancestors_answer(&analyzer, scope.token(), &x, &|| true).unwrap();
        let cause =
            RustProofCause::GeneratedSurface(RustGeneratedSurfaceReason::AmbiguousDeclarationKind);
        assert!(
            matches!(&proof.completion, RustProofCompletion::Open { first, rest } if first == &cause || rest.contains(&cause)),
            "{proof:?}"
        );
        let answer = analyzer.get_direct_ancestors(&x);
        assert!(!answer.open.is_empty(), "{answer:?}");
    }

    #[test]
    #[hardwon("#21121: all linked cfg declarations must contribute generated surface facts")]
    fn cfg_alternatives_preserve_edges_and_check_every_property() {
        use brokk_bifrost_rust::graph_support::RustGeneratedSurfaceReason;
        use brokk_bifrost_rust::hierarchy::generated_surface_reasons;
        for (first, second, open) in [
            ("", "", false),
            ("#[derive(Custom)]", "", true),
            ("", "#[derive(Custom)]", true),
        ] {
            let source = format!(
                "pub trait Trait {{}}\n#[cfg(feature = \"one\")] {first} pub struct Choice;\n#[cfg(not(feature = \"one\"))] {second} pub struct Choice;\nimpl Trait for Choice {{}}\n"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[
                ("src/lib.rs", "pub mod cls; pub mod other;"),
                ("src/cls.rs", &source),
                ("src/other.rs", "#[derive(Custom)] pub struct Choice;"),
            ]);
            let x = definition(&analyzer, "cls.Choice");
            let properties = analyzer
                .declaration_source_properties(x.source(), &|| true)
                .unwrap();
            let rows = properties.get(&x.physical_declaration_key()).unwrap();
            assert_eq!(rows.len(), 2);
            assert_ne!(rows[0].declaration, rows[1].declaration);
            let reasons = generated_surface_reasons(&analyzer, &x, &|| true).unwrap();
            assert_eq!(
                reasons.contains(&RustGeneratedSurfaceReason::GeneratedSurface),
                open
            );
            let answer = analyzer.get_direct_ancestors(&x);
            assert!(!answer.open.is_empty(), "{answer:?}");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), &x, &|| true).unwrap();
            let boundary = brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::UnexpandedImplBoundary,
            );
            match proof.completion {
                brokk_bifrost_rust::graph_support::RustProofCompletion::Open { first, rest } => {
                    assert!(first == boundary || rest.contains(&boundary));
                    let generated =
                        brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                            RustGeneratedSurfaceReason::GeneratedSurface,
                        );
                    assert_eq!(first == generated || rest.contains(&generated), open);
                }
                _ => panic!("expected open ancestor proof"),
            }
            assert_eq!(answer.edges, vec![definition(&analyzer, "cls.Trait")]);
            let other = definition(&analyzer, "other.Choice");
            assert!(!analyzer.get_direct_ancestors(&other).open.is_empty());
            let other_proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), &other, &|| true).unwrap();
            let generated = brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::GeneratedSurface,
            );
            assert!(
                matches!(&other_proof.completion, brokk_bifrost_rust::graph_support::RustProofCompletion::Open { first, rest } if first == &generated || rest.contains(&generated)),
                "{other_proof:?}"
            );
        }
    }

    #[test]
    #[hardwon("#21121: mixed trait and type alternatives cannot hide generated implementations")]
    fn mixed_kind_ancestor_eligibility_stays_open() {
        use brokk_bifrost_rust::graph_support::RustGeneratedSurfaceReason;
        use brokk_bifrost_rust::hierarchy::generated_surface_reasons;
        for alternative in ["trait Choice {}", "type Choice = u8;"] {
            let source = format!(
                "#[cfg(feature = \"one\")] {alternative} #[cfg(not(feature = \"one\"))] #[derive(Custom)] struct Choice;"
            );
            let (_fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", &source)]);
            let x = definition(&analyzer, "Choice");
            let reasons = generated_surface_reasons(&analyzer, &x, &|| true).unwrap();
            assert!(
                reasons.contains(&RustGeneratedSurfaceReason::AmbiguousDeclarationKind),
                "{alternative}: {reasons:?}"
            );
            let answer = analyzer.get_direct_ancestors(&x);
            assert!(!answer.open.is_empty(), "{alternative}: {answer:?}");
            let scope = AnalyzerQueryScope::new(&analyzer);
            let proof =
                rust_direct_ancestors_answer(&analyzer, scope.token(), &x, &|| true).unwrap();
            let cause = brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::AmbiguousDeclarationKind,
            );
            assert!(
                matches!(&proof.completion, brokk_bifrost_rust::graph_support::RustProofCompletion::Open { first, rest } if first == &cause || rest.contains(&cause)),
                "{alternative}: {proof:?}"
            );
            let generated = brokk_bifrost_rust::graph_support::RustProofCause::GeneratedSurface(
                RustGeneratedSurfaceReason::GeneratedSurface,
            );
            assert!(
                matches!(&proof.completion, brokk_bifrost_rust::graph_support::RustProofCompletion::Open { first, rest } if first == &generated || rest.contains(&generated)),
                "{alternative}: {proof:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#21121: missing or unavailable declaration properties cannot prove ancestors complete"
    )]
    fn missing_generated_surface_properties_stay_open() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_rust::graph_support::{RustCargoRouteError, RustGeneratedSurfaceReason};
        use brokk_bifrost_rust::hierarchy::generated_surface_reasons;
        let (fixture, analyzer) = analyzer_with_files(&[("src/lib.rs", "pub struct X;")]);
        let x = definition(&analyzer, "X");
        let missing = CodeUnit::new(x.source().clone(), x.kind(), "", "Missing");
        assert_eq!(
            generated_surface_reasons(&analyzer, &missing, &|| true).unwrap(),
            vec![RustGeneratedSurfaceReason::MissingProperty]
        );
        let absent = CodeUnit::new(
            ProjectFile::new(fixture.project_root(), "src/absent.rs"),
            x.kind(),
            "",
            "Missing",
        );
        assert!(matches!(
            generated_surface_reasons(&analyzer, &absent, &|| true),
            Err(RustCargoRouteError::Unavailable)
        ));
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
    fn canonical_macro_hierarchy_survives_a_mid_query_delete() {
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
        // The deleted file's impl header is open (unavailable syntax): no
        // edge is claimed for it, and the failed source read is recorded.
        assert_eq!(index.direct_ancestors.get(&target), None);
        assert!(scope.store_error().is_some());
        assert_ne!(trait_unit, target);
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
            brokk_bifrost_rust::hierarchy::rust_member_family_of(
                &analyzer,
                scope.token(),
                &hidden,
                &|owner, keep_going| analyzer.workspace_trait_spellings_while(owner, keep_going)
            )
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
