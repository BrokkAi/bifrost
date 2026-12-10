use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypestateCompilationFailure {
    Incomplete {
        reasons: Box<[PolicyIncompleteReason]>,
        diagnostic: Option<CodeQueryDiagnosticCode>,
        message: Box<str>,
        work: Box<PolicyWorkReport>,
    },
    Failed {
        reason: PolicyFailureReason,
        message: Box<str>,
        work: Box<PolicyWorkReport>,
    },
}

impl TypestateCompilationFailure {
    pub(crate) fn incomplete_many_with_work(
        mut reasons: Vec<PolicyIncompleteReason>,
        message: impl Into<Box<str>>,
        work: PolicyWorkReport,
    ) -> Self {
        reasons.sort();
        reasons.dedup();
        Self::Incomplete {
            reasons: reasons.into_boxed_slice(),
            diagnostic: None,
            message: message.into(),
            work: Box::new(work),
        }
    }

    pub(crate) fn binding_plan_budget(
        message: impl Into<Box<str>>,
        work: PolicyWorkReport,
    ) -> Self {
        Self::Incomplete {
            reasons: vec![PolicyIncompleteReason::PartialDiscovery].into_boxed_slice(),
            diagnostic: Some(CodeQueryDiagnosticCode::TypestateBindingPlanBudgetExhausted),
            message: message.into(),
            work: Box::new(work),
        }
    }

    pub(crate) fn failed(reason: PolicyFailureReason, message: impl Into<Box<str>>) -> Self {
        Self::failed_with_work(reason, message, PolicyWorkReport::default())
    }

    pub(crate) fn failed_with_work(
        reason: PolicyFailureReason,
        message: impl Into<Box<str>>,
        work: PolicyWorkReport,
    ) -> Self {
        Self::Failed {
            reason,
            message: message.into(),
            work: Box::new(work),
        }
    }
}
