//! Cancellation-aware, operation-local completion accumulation.
use super::model::*;
use brokk_bifrost_core::CancellationToken;

#[derive(Debug, Default)]
pub struct BatchCompletionLedger {
    reasons: ExactCompletionAccumulator,
    cancellation_observed: bool,
}

pub fn observational_clone_completion(
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
    cancellation_observed: &mut bool,
) -> ResolutionCompletion {
    let mut poll = || {
        *cancellation_observed |= poll_reverse_completion(cancellation, work);
        false
    };
    clone_completion_with_poll(completion, &mut poll)
        .expect("observational completion cloning never aborts evidence retention")
}

pub fn observational_combine_completion(
    left: &ResolutionCompletion,
    right: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
    cancellation_observed: &mut bool,
) -> ResolutionCompletion {
    let mut poll = || {
        *cancellation_observed |= poll_reverse_completion(cancellation, work);
        false
    };
    combine_completion_with_poll(left, right, &mut poll)
        .expect("observational completion union never aborts evidence retention")
}

fn observational_add_cancelled(
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
    observed: &mut bool,
) -> ResolutionCompletion {
    completion
        .with_reason_with_poll(ResolutionIncompleteReason::Cancelled, &mut || {
            *observed |= poll_reverse_completion(cancellation, work);
            false
        })
        .expect("observational completion polling cannot abort evidence retention")
}

impl BatchCompletionLedger {
    pub fn cancellation_observed(&self) -> bool {
        self.cancellation_observed
    }
    pub fn include(
        &mut self,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> bool {
        let mut cancellation_observed = cancellation.is_cancelled();
        cancellation_observed |= poll_reverse_completion(cancellation, work);
        if let ResolutionCompletion::Incomplete(_) = completion {
            let mut poll = || {
                cancellation_observed |= poll_reverse_completion(cancellation, work);
                false
            };
            self.reasons
                .include(completion, &mut poll)
                .expect("observational completion polling cannot abort evidence retention");
            let cancelled_reason = self
                .reasons
                .state
                .as_ref()
                .expect("incomplete evidence is retained")
                .contains_with_poll(&ResolutionIncompleteReason::Cancelled, &mut poll)
                .expect("observational membership polling cannot abort evidence retention");
            cancellation_observed |= cancelled_reason;
        }
        self.cancellation_observed |= cancellation_observed | cancellation.is_cancelled();
        self.cancellation_observed
    }

    pub fn include_reason(&mut self, reason: ResolutionIncompleteReason) {
        self.reasons
            .include_reason(reason, &mut || false)
            .expect("non-cancellable completion union cannot abort");
        self.cancellation_observed |= reason == ResolutionIncompleteReason::Cancelled;
    }

    pub fn is_complete(&self) -> bool {
        self.reasons.state.is_none() && !self.cancellation_observed
    }

    pub fn finish_semantic(
        self,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        let mut cancellation_observed = self.cancellation_observed | cancellation.is_cancelled();
        let completion = self
            .reasons
            .finish(&mut || {
                cancellation_observed |= poll_reverse_completion(cancellation, work);
                false
            })
            .expect("observational completion polling cannot abort evidence retention");
        (
            completion,
            cancellation_observed | cancellation.is_cancelled(),
        )
    }

    pub fn finish(
        self,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        let (completion, mut cancellation_observed) = self.finish_semantic(cancellation, work);
        if !cancellation_observed {
            return (completion, false);
        }
        let completion = observational_add_cancelled(
            &completion,
            cancellation,
            work,
            &mut cancellation_observed,
        );
        (completion, cancellation_observed)
    }
}

/// Completion evidence retained for a cancellation fallback.
#[derive(Debug, Default)]
pub struct CancellationEvidenceLedger {
    state: ExactCompletionAccumulator,
    cancellation_observed: bool,
}

impl CancellationEvidenceLedger {
    pub fn include(
        &mut self,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> bool {
        let mut observed = cancellation.is_cancelled();
        if let ResolutionCompletion::Incomplete(reasons) = completion {
            observed |= reasons.contains(&ResolutionIncompleteReason::Cancelled);
        }
        self.state
            .include(completion, &mut || {
                observed |= poll_reverse_completion(cancellation, work);
                false
            })
            .expect("observational completion polling cannot abort evidence retention");
        self.cancellation_observed |= observed | cancellation.is_cancelled();
        self.cancellation_observed
    }
    pub fn include_reason(&mut self, reason: ResolutionIncompleteReason) {
        self.state
            .include_reason(reason, &mut || false)
            .expect("non-cancellable union cannot abort");
        self.cancellation_observed |= reason == ResolutionIncompleteReason::Cancelled;
    }
    pub fn observe_row(&mut self, cancellation: &CancellationToken, work: &mut usize) -> bool {
        self.cancellation_observed |= super::observe_resolution_row(cancellation, work);
        self.cancellation_observed
    }
    pub const fn cancellation_observed(&self) -> bool {
        self.cancellation_observed
    }
    pub fn absorb(
        &mut self,
        other: Self,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> bool {
        self.cancellation_observed |= other.cancellation_observed | cancellation.is_cancelled();
        let completion = other
            .state
            .finish(&mut || {
                self.cancellation_observed |= poll_reverse_completion(cancellation, work);
                false
            })
            .expect("observational completion polling cannot abort evidence retention");
        self.include(&completion, cancellation, work)
    }
    pub fn finish(
        self,
        force_cancelled: bool,
        cancellation: &CancellationToken,
        work: &mut usize,
    ) -> (ResolutionCompletion, bool) {
        let mut observed =
            force_cancelled | self.cancellation_observed | cancellation.is_cancelled();
        let mut completion = self
            .state
            .finish(&mut || {
                observed |= poll_reverse_completion(cancellation, work);
                false
            })
            .expect("observational completion polling cannot abort evidence retention");
        observed |= cancellation.is_cancelled();
        if observed {
            completion =
                observational_add_cancelled(&completion, cancellation, work, &mut observed);
        }
        (completion, observed)
    }
}

pub fn poll_reverse_completion(cancellation: &CancellationToken, work: &mut usize) -> bool {
    super::poll_resolution_work(cancellation, work)
}

pub fn include_cancelled_in_finished_completion(
    completion: &mut ResolutionCompletion,
    cancellation: &CancellationToken,
    work: &mut usize,
) {
    let current = std::mem::replace(completion, ResolutionCompletion::Complete);
    let mut observed = false;
    *completion = observational_add_cancelled(&current, cancellation, work, &mut observed);
}
