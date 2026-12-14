//! Validated policy execution progress and timing metadata.

use crate::{PolicyExecutionStage, PolicyExecutionTermination, PolicyId, PolicyStageTiming};
use serde::Serialize;
use std::fmt;
use std::mem::size_of;

const MAX_POLICY_EXECUTION_STAGES: usize = 8;
const MAX_POLICY_EXECUTION_PROGRESS_IDS: usize = crate::MAX_POLICIES_PER_BATCH;

#[doc(hidden)]
pub fn tighten_vec<T>(values: &mut Vec<T>) {
    *values = std::mem::take(values).into_boxed_slice().into_vec();
}

/// Where each policy of a batch stood when the batch ended.
///
/// The lists are disjoint and say what happened to each policy, not where it
/// sat in policy order: a parallel batch can finish a later policy before an
/// earlier one, and a policy dispatched after the batch deadline can still
/// finish when its work was already cached (#7557).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyExecutionProgress {
    /// Policies whose evaluation ended on its own, whatever its verdict.
    pub completed: Vec<PolicyId>,
    /// Policies the batch deadline stopped while they were running.
    pub interrupted: Vec<PolicyId>,
    /// Policies their own deadline stopped while the batch went on.
    pub timed_out: Vec<PolicyId>,
    /// Policies that had not started when the batch deadline passed.
    pub pending: Vec<PolicyId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PolicyExecutionMetadata {
    total_elapsed_ms: u64,
    stage_timings: Vec<PolicyStageTiming>,
    termination: Option<PolicyExecutionTermination>,
    terminal_stage: Option<PolicyExecutionStage>,
    /// The first interrupted policy in policy order, kept for readers of the
    /// single-policy field that predates `interrupted_policy_ids`.
    active_policy_id: Option<PolicyId>,
    completed_policy_ids: Vec<PolicyId>,
    pending_policy_ids: Vec<PolicyId>,
    // Omitted when empty, so a report that ran to completion stays
    // byte-identical to one written before these lists existed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interrupted_policy_ids: Vec<PolicyId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    timed_out_policy_ids: Vec<PolicyId>,
}

impl PolicyExecutionMetadata {
    #[doc(hidden)]
    pub fn maximum_retained_size(policy_count: usize) -> usize {
        size_of::<Self>()
            .saturating_add(
                MAX_POLICY_EXECUTION_STAGES.saturating_mul(size_of::<PolicyStageTiming>()),
            )
            .saturating_add(
                // The active policy is also one of the interrupted ones.
                policy_count
                    .min(MAX_POLICY_EXECUTION_PROGRESS_IDS)
                    .saturating_add(1)
                    .saturating_mul(size_of::<PolicyId>().saturating_add(200)),
            )
    }

    pub fn try_new(
        total_elapsed_ms: u64,
        mut stage_timings: Vec<PolicyStageTiming>,
        termination: Option<PolicyExecutionTermination>,
        terminal_stage: Option<PolicyExecutionStage>,
        active_policy_id: Option<PolicyId>,
        progress: PolicyExecutionProgress,
    ) -> Result<Self, PolicyExecutionMetadataError> {
        let PolicyExecutionProgress {
            completed: mut completed_policy_ids,
            interrupted: mut interrupted_policy_ids,
            timed_out: mut timed_out_policy_ids,
            pending: mut pending_policy_ids,
        } = progress;
        if stage_timings.len() > MAX_POLICY_EXECUTION_STAGES {
            return Err(PolicyExecutionMetadataError::TooManyStageTimings {
                max: MAX_POLICY_EXECUTION_STAGES,
            });
        }
        stage_timings.sort_by_key(PolicyStageTiming::stage);
        if stage_timings
            .windows(2)
            .any(|pair| pair[0].stage() == pair[1].stage())
        {
            return Err(PolicyExecutionMetadataError::DuplicateStageTiming);
        }
        if termination.is_some() != terminal_stage.is_some() {
            return Err(PolicyExecutionMetadataError::InconsistentTermination);
        }
        if termination.is_none()
            && (!interrupted_policy_ids.is_empty() || !pending_policy_ids.is_empty())
        {
            return Err(PolicyExecutionMetadataError::IncompleteProgressWithoutTermination);
        }
        if active_policy_id
            .as_ref()
            .is_some_and(|policy_id| !interrupted_policy_ids.contains(policy_id))
            || (active_policy_id.is_none() && !interrupted_policy_ids.is_empty())
        {
            return Err(PolicyExecutionMetadataError::ActivePolicyNotInterrupted);
        }

        let mut all = Vec::with_capacity(
            completed_policy_ids.len()
                + interrupted_policy_ids.len()
                + timed_out_policy_ids.len()
                + pending_policy_ids.len(),
        );
        for ids in [
            &mut completed_policy_ids,
            &mut interrupted_policy_ids,
            &mut timed_out_policy_ids,
            &mut pending_policy_ids,
        ] {
            ids.sort();
            if ids.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(PolicyExecutionMetadataError::DuplicatePolicyProgress);
            }
            all.extend(ids.iter());
        }
        if all.len() > MAX_POLICY_EXECUTION_PROGRESS_IDS {
            return Err(PolicyExecutionMetadataError::TooManyPolicyProgressIds {
                max: MAX_POLICY_EXECUTION_PROGRESS_IDS,
            });
        }
        all.sort();
        if all.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(PolicyExecutionMetadataError::OverlappingPolicyProgress);
        }

        tighten_vec(&mut stage_timings);
        tighten_vec(&mut completed_policy_ids);
        tighten_vec(&mut interrupted_policy_ids);
        tighten_vec(&mut timed_out_policy_ids);
        tighten_vec(&mut pending_policy_ids);
        Ok(Self {
            total_elapsed_ms,
            stage_timings,
            termination,
            terminal_stage,
            active_policy_id,
            completed_policy_ids,
            pending_policy_ids,
            interrupted_policy_ids,
            timed_out_policy_ids,
        })
    }

    pub const fn total_elapsed_ms(&self) -> u64 {
        self.total_elapsed_ms
    }

    pub fn stage_timings(&self) -> &[PolicyStageTiming] {
        &self.stage_timings
    }

    pub const fn termination(&self) -> Option<PolicyExecutionTermination> {
        self.termination
    }

    pub const fn terminal_stage(&self) -> Option<PolicyExecutionStage> {
        self.terminal_stage
    }

    pub const fn active_policy_id(&self) -> Option<&PolicyId> {
        self.active_policy_id.as_ref()
    }

    pub fn completed_policy_ids(&self) -> &[PolicyId] {
        &self.completed_policy_ids
    }

    pub fn pending_policy_ids(&self) -> &[PolicyId] {
        &self.pending_policy_ids
    }

    pub fn interrupted_policy_ids(&self) -> &[PolicyId] {
        &self.interrupted_policy_ids
    }

    pub fn timed_out_policy_ids(&self) -> &[PolicyId] {
        &self.timed_out_policy_ids
    }

    /// Every list of policy progress, for a caller that rebuilds the metadata.
    pub fn progress(&self) -> PolicyExecutionProgress {
        PolicyExecutionProgress {
            completed: self.completed_policy_ids.clone(),
            interrupted: self.interrupted_policy_ids.clone(),
            timed_out: self.timed_out_policy_ids.clone(),
            pending: self.pending_policy_ids.clone(),
        }
    }
}

impl PolicyExecutionMetadata {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        let id_storage = |ids: &Vec<PolicyId>| {
            ids.iter().fold(
                ids.capacity().saturating_mul(size_of::<PolicyId>()),
                |total, id| total.saturating_add(id.as_str().len()),
            )
        };
        size_of::<Self>()
            .saturating_add(
                self.active_policy_id
                    .as_ref()
                    .map_or(0, |id| id.as_str().len()),
            )
            .saturating_add(
                self.stage_timings
                    .capacity()
                    .saturating_mul(size_of::<PolicyStageTiming>()),
            )
            .saturating_add(id_storage(&self.completed_policy_ids))
            .saturating_add(id_storage(&self.pending_policy_ids))
            .saturating_add(id_storage(&self.interrupted_policy_ids))
            .saturating_add(id_storage(&self.timed_out_policy_ids))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyExecutionMetadataError {
    TooManyStageTimings { max: usize },
    DuplicateStageTiming,
    InconsistentTermination,
    IncompleteProgressWithoutTermination,
    ActivePolicyNotInterrupted,
    DuplicatePolicyProgress,
    TooManyPolicyProgressIds { max: usize },
    OverlappingPolicyProgress,
}

impl fmt::Display for PolicyExecutionMetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyStageTimings { max } => {
                write!(
                    formatter,
                    "policy execution accepts at most {max} stage timings"
                )
            }
            Self::DuplicateStageTiming => {
                formatter.write_str("policy execution stage timings must be unique")
            }
            Self::InconsistentTermination => formatter.write_str(
                "policy execution termination and terminal stage must be present together",
            ),
            Self::IncompleteProgressWithoutTermination => formatter.write_str(
                "interrupted or pending policy progress requires an execution termination",
            ),
            Self::ActivePolicyNotInterrupted => formatter.write_str(
                "the active policy must be interrupted, and interrupted policies need an active one",
            ),
            Self::DuplicatePolicyProgress => {
                formatter.write_str("policy execution progress IDs must be unique")
            }
            Self::TooManyPolicyProgressIds { max } => write!(
                formatter,
                "policy execution accepts at most {max} progress policy IDs"
            ),
            Self::OverlappingPolicyProgress => formatter.write_str(
                "policy execution completed, interrupted, timed-out, and pending policy IDs must not overlap",
            ),
        }
    }
}

impl std::error::Error for PolicyExecutionMetadataError {}
