//! Policy execution timing and termination contracts.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExecutionStage {
    PolicySelection,
    SuppressionPreflight,
    WorkspaceSnapshot,
    PolicyRegistration,
    PolicyPreparation,
    DiffBase,
    PolicyEvaluation,
    ReportConstruction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExecutionTermination {
    DeadlineExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PolicyStageTiming {
    stage: PolicyExecutionStage,
    elapsed_ms: u64,
}

impl PolicyStageTiming {
    pub const fn new(stage: PolicyExecutionStage, elapsed_ms: u64) -> Self {
        Self { stage, elapsed_ms }
    }

    pub fn from_duration(stage: PolicyExecutionStage, elapsed: std::time::Duration) -> Self {
        Self::new(
            stage,
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        )
    }

    pub const fn stage(&self) -> PolicyExecutionStage {
        self.stage
    }

    pub const fn elapsed_ms(&self) -> u64 {
        self.elapsed_ms
    }
}
