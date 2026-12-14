//! Generation-bound selected inverse handles. Each query owns its candidates
//! and projections; the handle retains only analyzer handles and cancellation.

use super::reference_edges::{
    EdgeCompleteness, EdgeDerivationResult, EdgeIncompleteReason, SelectedInverseIndexOutcome,
    SelectedInverseReferenceIndex,
};
use crate::analyzer::{CodeUnit, IAnalyzer};
use brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance;
use brokk_bifrost_core::cancellation::CancellationToken;

#[doc(hidden)]
pub enum SelectedInverseFailure {
    Unavailable(String),
    Stale(String),
    Cancelled,
    StoreError(String),
}

impl From<SelectedInverseFailure> for SelectedInverseIndexOutcome {
    fn from(failure: SelectedInverseFailure) -> Self {
        match failure {
            SelectedInverseFailure::Unavailable(detail) => Self::Unavailable(detail),
            SelectedInverseFailure::Stale(detail) => Self::Stale(detail),
            SelectedInverseFailure::Cancelled => Self::Cancelled,
            SelectedInverseFailure::StoreError(detail) => Self::StoreError(detail),
        }
    }
}

/// Language admission and projection. Admission clones the analyzer only after
/// checking its original selected state; no operation survives admission.
#[doc(hidden)]
pub trait SelectedInverseAdapter: Send + Sync + Sized + 'static {
    fn admit(
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<(u64, Self), SelectedInverseFailure>;

    fn current_generation(&self) -> u64;

    /// None means the target is uncovered, without a query failure diagnostic.
    fn query(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<Option<EdgeDerivationResult>, SelectedInverseFailure>;
}

#[doc(hidden)]
pub struct LazySelectedInverse<A> {
    generation: u64,
    adapter: A,
    cancellation: CancellationToken,
}

impl<A: SelectedInverseAdapter> LazySelectedInverse<A> {
    pub fn build(
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Result<Self, SelectedInverseFailure> {
        let (generation, adapter) = A::admit(analyzer, cancellation)?;
        Ok(Self {
            generation,
            adapter,
            cancellation: cancellation.clone(),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    fn incomplete(&self, reason: EdgeIncompleteReason) -> EdgeDerivationResult {
        EdgeDerivationResult::incomplete(vec![reason], EdgeProvenance::Inverse, self.generation)
    }
}

impl<A: SelectedInverseAdapter> SelectedInverseReferenceIndex for LazySelectedInverse<A> {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn inverse_for(&self, target: &CodeUnit) -> EdgeDerivationResult {
        if self.adapter.current_generation() != self.generation {
            return self.incomplete(EdgeIncompleteReason::InverseIndexResolutionIncomplete);
        }
        let queried = self.adapter.query(target, &self.cancellation);
        // The store pin covers selected store reads only. Source read live from
        // the project and a selection an adapter re-takes per query move with
        // `analysis_generation`, so an update that lands during the query
        // would leave an answer stamped with a generation this index was not
        // admitted at. A failure already carries no rows and keeps its own
        // reason; an answer's rows are dropped, keeping a cancellation it or
        // the request reported.
        if self.adapter.current_generation() != self.generation
            && let Ok(answer) = &queried
        {
            let cancelled = self.cancellation.is_cancelled()
                || answer.as_ref().is_some_and(|answer| {
                    matches!(
                        &answer.completeness,
                        EdgeCompleteness::Incomplete { reasons }
                            if reasons.contains(&EdgeIncompleteReason::Cancelled)
                    )
                });
            return self.incomplete(if cancelled {
                EdgeIncompleteReason::Cancelled
            } else {
                EdgeIncompleteReason::InverseIndexResolutionIncomplete
            });
        }
        match queried {
            Ok(Some(answer)) => answer,
            Ok(None) => self.incomplete(EdgeIncompleteReason::InverseIndexTargetUncovered),
            Err(failure) => {
                let reason = match failure {
                    SelectedInverseFailure::Unavailable(detail) => {
                        EdgeIncompleteReason::SelectedInverseIndexUnavailable {
                            reason_kind: "unavailable".into(),
                            reason: detail,
                        }
                    }
                    SelectedInverseFailure::Stale(detail) => {
                        EdgeIncompleteReason::SelectedInverseIndexUnavailable {
                            reason_kind: "stale".into(),
                            reason: detail,
                        }
                    }
                    SelectedInverseFailure::Cancelled => EdgeIncompleteReason::Cancelled,
                    SelectedInverseFailure::StoreError(detail) => {
                        EdgeIncompleteReason::SelectedInverseIndexUnavailable {
                            reason_kind: "store_error".into(),
                            reason: detail,
                        }
                    }
                };
                self.incomplete(reason)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering};

    const ANSWERS: u8 = 0;
    const FAILS_CANCELLED: u8 = 1;
    const ANSWERS_CANCELLED: u8 = 2;

    /// Admitted at generation 7; a query that begins at 7 advances it to 8,
    /// then answers, fails as cancelled, or answers with a cancellation, by
    /// `MODE`.
    struct MovesDuringQuery<const MODE: u8>(AtomicU64);
    impl<const MODE: u8> SelectedInverseAdapter for MovesDuringQuery<MODE> {
        fn admit(
            _: &dyn IAnalyzer,
            _: &CancellationToken,
        ) -> Result<(u64, Self), SelectedInverseFailure> {
            Ok((7, Self(AtomicU64::new(7))))
        }
        fn current_generation(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
        fn query(
            &self,
            _: &CodeUnit,
            _: &CancellationToken,
        ) -> Result<Option<EdgeDerivationResult>, SelectedInverseFailure> {
            self.0.store(8, Ordering::SeqCst);
            if MODE == FAILS_CANCELLED {
                return Err(SelectedInverseFailure::Cancelled);
            }
            let reasons = if MODE == ANSWERS_CANCELLED {
                vec![EdgeIncompleteReason::Cancelled]
            } else {
                Vec::new()
            };
            Ok(Some(EdgeDerivationResult::incomplete(
                reasons,
                EdgeProvenance::Inverse,
                8,
            )))
        }
    }

    fn moved_query_answer<const MODE: u8>() -> EdgeDerivationResult {
        let temp = tempfile::tempdir().unwrap();
        let analyzer = super::super::identity_routes::tests::MetadataAnalyzer::new(temp.path());
        let target = CodeUnit::new(
            crate::analyzer::ProjectFile::new(temp.path(), "example.py"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "f",
        );
        let Ok(index) = LazySelectedInverse::<MovesDuringQuery<MODE>>::build(
            &analyzer,
            &CancellationToken::default(),
        ) else {
            panic!("admitted")
        };
        index.inverse_for(&target)
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#20290: LazySelectedInverse::inverse_for fenced only before the query, so an answer from a generation that moved during the query was returned as the admitted index's answer"
    )]
    #[test]
    fn generation_moving_during_the_query_is_not_returned_as_an_answer() {
        let answer = moved_query_answer::<ANSWERS>();
        assert!(answer.edges.is_empty());
        assert_eq!(answer.generation, 7);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Incomplete {
                reasons: vec![EdgeIncompleteReason::InverseIndexResolutionIncomplete]
            }
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#20290: the post-query generation fence replaced a cancelled query's Cancelled report with a stale-generation reason"
    )]
    #[test]
    fn cancellation_is_reported_even_when_the_generation_moved() {
        // Whether the adapter fails as cancelled or answers with a
        // cancellation (as the Python projection does), the stale answer is
        // dropped and the cancellation is reported.
        for answer in [
            moved_query_answer::<FAILS_CANCELLED>(),
            moved_query_answer::<ANSWERS_CANCELLED>(),
        ] {
            assert!(answer.edges.is_empty());
            assert_eq!(answer.generation, 7);
            assert_eq!(
                answer.completeness,
                EdgeCompleteness::Incomplete {
                    reasons: vec![EdgeIncompleteReason::Cancelled]
                }
            );
        }
    }

    struct Uncovered;
    impl SelectedInverseAdapter for Uncovered {
        fn admit(
            _: &dyn IAnalyzer,
            _: &CancellationToken,
        ) -> Result<(u64, Self), SelectedInverseFailure> {
            Ok((7, Self))
        }
        fn current_generation(&self) -> u64 {
            7
        }
        fn query(
            &self,
            _: &CodeUnit,
            cancellation: &CancellationToken,
        ) -> Result<Option<EdgeDerivationResult>, SelectedInverseFailure> {
            if cancellation.is_cancelled() {
                Err(SelectedInverseFailure::Cancelled)
            } else {
                Ok(None)
            }
        }
    }
    #[test]
    fn uncovered_adapter_target_and_cancelled_request_have_distinct_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let analyzer = super::super::identity_routes::tests::MetadataAnalyzer::new(temp.path());
        let target = CodeUnit::new(
            crate::analyzer::ProjectFile::new(temp.path(), "example.py"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "f",
        );
        let cancellation = CancellationToken::default();
        let Ok(index) = LazySelectedInverse::<Uncovered>::build(&analyzer, &cancellation) else {
            panic!("admitted")
        };
        let answer = index.inverse_for(&target);
        assert!(answer.edges.is_empty());
        assert_eq!(answer.generation, 7);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Incomplete {
                reasons: vec![EdgeIncompleteReason::InverseIndexTargetUncovered]
            }
        );
        assert!(!cancellation.is_cancelled());
        cancellation.cancel();
        let answer = index.inverse_for(&target);
        assert!(answer.edges.is_empty());
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Incomplete {
                reasons: vec![EdgeIncompleteReason::Cancelled]
            }
        );
    }
}
