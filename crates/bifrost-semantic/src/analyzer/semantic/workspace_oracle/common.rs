//! Shared staging and handle-validation mechanics for workspace oracles.

use crate::analyzer::semantic::EvidenceCompleteness;

use crate::analyzer::semantic::EvidenceHandle;

use crate::analyzer::semantic::EvidenceId;

use crate::analyzer::semantic::OracleContractError;

use crate::analyzer::semantic::ProcedureHandle;

use crate::analyzer::semantic::ProofStatus;

use crate::analyzer::semantic::SemanticArtifactCollector;

use crate::analyzer::semantic::SemanticBudget;

use crate::analyzer::semantic::SemanticBudgetExceeded;

use crate::analyzer::semantic::SemanticCapability;

use crate::analyzer::semantic::SemanticExecutionBudget;

use crate::analyzer::semantic::SemanticProviderError;

use crate::analyzer::semantic::SemanticRequest;

use crate::analyzer::semantic::SemanticWork;

use crate::analyzer::semantic::ValueHandle;

use crate::analyzer::semantic::ValueId;

use brokk_bifrost_core::hash::HashSet;

#[derive(Debug)]
#[doc(hidden)]
pub enum Interruption {
    Budget(SemanticBudgetExceeded),
    Cancelled,
}

#[doc(hidden)]
pub struct WorkStager {
    #[doc(hidden)]
    pub budget: SemanticBudget,
    #[doc(hidden)]
    pub work: SemanticWork,
    execution: Option<SemanticExecutionBudget>,
    artifact_collector: Option<SemanticArtifactCollector>,
    refusal_mark: Option<crate::analyzer::semantic::SemanticBudgetRefusalMark>,
    heap_ancestry: crate::analyzer::semantic::HeapAncestry,
}

impl WorkStager {
    #[doc(hidden)]
    pub fn new(request: &SemanticRequest<'_>) -> Self {
        Self {
            budget: request.budget.clone(),
            work: SemanticWork::default(),
            execution: request.execution_budget().cloned(),
            artifact_collector: request.artifact_collector().cloned(),
            refusal_mark: request.refusal_mark().cloned(),
            heap_ancestry: request.heap_ancestry().clone(),
        }
    }

    #[doc(hidden)]
    pub fn heap_ancestry(&self) -> &crate::analyzer::semantic::HeapAncestry {
        &self.heap_ancestry
    }

    #[doc(hidden)]
    pub fn request<'a>(
        &'a mut self,
        cancellation: &'a brokk_bifrost_core::CancellationToken,
    ) -> SemanticRequest<'a> {
        let request = SemanticRequest::from_ancestry(
            &mut self.budget,
            cancellation,
            self.execution.as_ref(),
            self.heap_ancestry.clone(),
        );
        let request = match &self.refusal_mark {
            Some(mark) => request.observing_refusals_since(mark.clone()),
            None => request,
        };
        match &self.artifact_collector {
            Some(collector) => request.with_artifact_collector(collector),
            None => request,
        }
    }

    /// Run a query whose answer the caller reduces to a value that holds no
    /// rows. The admissions the query leaves with no registered holder are
    /// scratch: refund them on every exit, keeping performed work, peaks and the
    /// census of artifacts and owners the query registered. A caller that keeps
    /// the answer must not use this, because the answer's rows are then held.
    #[doc(hidden)]
    pub fn with_scratch_admissions<T>(
        &mut self,
        cancellation: &brokk_bifrost_core::CancellationToken,
        query: impl FnOnce(&mut SemanticRequest<'_>) -> T,
    ) -> T {
        let mark = self.budget.scratch_mark();
        let result = query(&mut self.request(cancellation));
        self.budget.release_scratch_since(&mark);
        result
    }

    #[track_caller]
    #[doc(hidden)]
    pub fn admit(&mut self, work: SemanticWork) -> Result<(), Interruption> {
        let reported = self.work.conservative_add(work);
        if let Err(exceeded) = self.budget.admit(work) {
            self.work = reported;
            return Err(Interruption::Budget(exceeded));
        }
        self.work = reported;
        Ok(())
    }
    #[track_caller]
    #[doc(hidden)]
    pub fn charge_work(&mut self, work: SemanticWork) {
        let reported = self.work.conservative_add(work);
        self.budget.charge_work(work);
        self.work = reported;
    }
}

#[doc(hidden)]
pub fn internal_contract(context: &str, error: OracleContractError) -> SemanticProviderError {
    SemanticProviderError::internal(format!("{context}: {error}"))
}

#[doc(hidden)]
pub fn value_flow_core_capabilities_are_open(procedure: &ProcedureHandle) -> bool {
    let capabilities = procedure.artifact().capabilities();
    [
        SemanticCapability::Values,
        SemanticCapability::Assignments,
        SemanticCapability::Allocations,
        SemanticCapability::LocalFlow,
        SemanticCapability::ParameterFlow,
        SemanticCapability::ReceiverFlow,
        SemanticCapability::ReturnFlow,
    ]
    .into_iter()
    .any(|capability| !capabilities.is_available(capability))
}

#[doc(hidden)]
pub fn evidence_handle(
    procedure: &ProcedureHandle,
    id: EvidenceId,
) -> Result<EvidenceHandle, SemanticProviderError> {
    procedure
        .evidence_handle(id)
        .ok_or_else(|| SemanticProviderError::internal("semantic row has no evidence handle"))
}

#[doc(hidden)]
pub fn dedup_evidence(evidence: impl IntoIterator<Item = EvidenceHandle>) -> Vec<EvidenceHandle> {
    // Handles compare by artifact instance, procedure, and evidence row, so a
    // request-local set gives the same exact members as the former linear
    // membership test without rescanning the retained prefix.
    let mut seen: HashSet<EvidenceHandle> = HashSet::default();
    let mut result = Vec::new();
    for handle in evidence {
        if seen.insert(handle.clone()) {
            result.push(handle);
        }
    }
    result
}

#[doc(hidden)]
pub fn evidence_quality(evidence: &[EvidenceHandle]) -> (ProofStatus, EvidenceCompleteness) {
    let proof = evidence
        .iter()
        .find_map(|handle| {
            let row = handle
                .procedure()
                .semantics()
                .evidence_row(handle.id())
                .expect("evidence handles are validated at construction");
            (!matches!(row.proof, ProofStatus::Proven)).then(|| row.proof.clone())
        })
        .unwrap_or(ProofStatus::Proven);
    let completeness = evidence
        .iter()
        .find_map(|handle| {
            let row = handle
                .procedure()
                .semantics()
                .evidence_row(handle.id())
                .expect("evidence handles are validated at construction");
            (!matches!(row.completeness, EvidenceCompleteness::Complete))
                .then(|| row.completeness.clone())
        })
        .unwrap_or(EvidenceCompleteness::Complete);
    (proof, completeness)
}

#[doc(hidden)]
pub fn value_handle(
    procedure: &ProcedureHandle,
    id: ValueId,
) -> Result<ValueHandle, SemanticProviderError> {
    procedure
        .value_handle(id)
        .ok_or_else(|| SemanticProviderError::internal("semantic effect has a stale value ID"))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::semantic::workspace_oracle::common::*;

    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::sync::Arc;

    #[test]
    fn work_stager_propagates_the_complete_artifact_collector() {
        let collector = SemanticArtifactCollector::new();
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let request =
            SemanticRequest::new(&mut budget, &cancellation).with_artifact_collector(&collector);
        let mut staged = WorkStager::new(&request);
        let nested = staged.request(&cancellation);
        let propagated = nested
            .artifact_collector()
            .expect("staged workspace-oracle requests retain the collector");

        assert!(propagated.shares_state(&collector));
    }

    fn evidence(rows: usize) -> SemanticWork {
        SemanticWork {
            evidence: rows,
            ..SemanticWork::default()
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10530: a query reduced to a flag left its publication census on the ledger, so later Output units paid for it"
    )]
    fn scratch_admissions_are_refunded_on_every_exit_and_owned_rows_are_kept() {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::uniform(1_000).unwrap();
        let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));

        // An answer that was reduced to a value without rows closes on success.
        let flag = staged.with_scratch_admissions(&cancellation, |request| {
            request.budget.admit(evidence(10)).unwrap();
            true
        });
        assert!(flag);
        assert_eq!(staged.budget.resident().evidence, 0);

        // It closes on the error exit as well.
        let failed: Result<(), ()> = staged.with_scratch_admissions(&cancellation, |request| {
            request.budget.admit(evidence(7)).unwrap();
            Err(())
        });
        assert!(failed.is_err());
        assert_eq!(staged.budget.resident().evidence, 0);

        // Rows a registered holder owns stay, and only the rest is refunded.
        let owner = Arc::new(());
        staged.with_scratch_admissions(&cancellation, |request| {
            let before = request.budget.replay_snapshot();
            request.budget.admit(evidence(5)).unwrap();
            request.budget.bind_replay_holder(&owner, &before);
            request.budget.admit(evidence(3)).unwrap();
        });
        assert_eq!(staged.budget.resident().evidence, 5);

        // Performed work and cumulative telemetry are never refunded.
        assert_eq!(staged.budget.used().evidence, 25);
        assert_eq!(staged.budget.performed().evidence, 25);
        drop(owner);
        assert_eq!(staged.budget.resident().evidence, 0);
    }
}
