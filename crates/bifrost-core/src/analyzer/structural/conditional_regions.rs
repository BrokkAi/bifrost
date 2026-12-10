//! Query-time activation evidence for conditional compilation, bounded to one file.

use std::ops::Range;

/// A language decides a condition; the shared algorithm does not interpret it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionValue {
    Decided(bool),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    CertainActive,
    DecidedInactive,
    Uncertain,
}

/// Certainty of a chain's selected prefix. Later conditions cannot affect it.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChainActivation {
    pub uncertain: bool,
    selected: Option<usize>,
}

impl ChainActivation {
    pub fn branch(self, index: usize, condition: ConditionValue) -> Activation {
        if condition == ConditionValue::Decided(false) {
            Activation::DecidedInactive
        } else if self.uncertain {
            Activation::Uncertain
        } else if self.selected == Some(index) {
            Activation::CertainActive
        } else {
            Activation::DecidedInactive
        }
    }
}

/// Mirror deterministic first-branch selection while keeping unknown proof
/// separate from selection. An else branch supplies Decided(true).
pub fn chain_activation(conditions: impl IntoIterator<Item = ConditionValue>) -> ChainActivation {
    let mut answer = ChainActivation::default();
    for (index, condition) in conditions.into_iter().enumerate() {
        if answer.selected.is_none() {
            answer.uncertain |= condition == ConditionValue::Unknown;
            if condition != ConditionValue::Decided(false) {
                answer.selected = Some(index);
            }
        }
    }
    answer
}

#[derive(Debug, Clone)]
pub struct ConditionalRegion {
    pub range: Range<usize>,
    pub activation: Activation,
    /// Authored text omitted by the parser, whose absence proves nothing.
    pub omitted: bool,
}

/// Nonoverlapping intervals. Inactive ancestors dominate uncertain descendants;
/// an active nested chain cannot establish that an uncertain ancestor executes.
#[derive(Debug, Clone, Default)]
pub struct ConditionalRegions {
    regions: Vec<ConditionalRegion>,
    omitted_text: Vec<Range<usize>>,
}

impl ConditionalRegions {
    pub fn new(regions: Vec<ConditionalRegion>, source: &str) -> Self {
        struct Unbounded;
        impl super::admission::StructuralAdmission for Unbounded {
            fn reserve(
                &mut self,
                _: usize,
            ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
                Ok(())
            }
            fn release(&mut self, _: usize) {}
        }
        Self::try_new(regions, source, &mut Unbounded).expect("unbounded conditional regions")
    }

    /// Build the interval projection while admitting each event and result backing.
    pub fn try_new(
        regions: impl IntoIterator<Item = ConditionalRegion>,
        source: &str,
        admission: &mut dyn super::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use super::admission::{AdmissionFrame, try_push, vec_bytes};
        let mut frame = AdmissionFrame::new(admission);
        let mut events = Vec::new();
        for region in regions {
            assert!(region.range.start <= region.range.end && region.range.end <= source.len());
            let counts = [
                i32::from(region.activation == Activation::DecidedInactive),
                i32::from(region.activation == Activation::Uncertain),
                i32::from(region.omitted),
            ];
            try_push(&mut events, (region.range.start, counts), &mut frame)?;
            try_push(
                &mut events,
                (region.range.end, counts.map(|count| -count)),
                &mut frame,
            )?;
        }
        events.sort_unstable_by_key(|event| event.0);
        let mut result = Self::default();
        let mut counts = [0; 3];
        let mut start = 0;
        for &(end, delta) in &events {
            if start < end {
                let activation = if counts[0] > 0 {
                    Activation::DecidedInactive
                } else if counts[1] > 0 {
                    Activation::Uncertain
                } else {
                    Activation::CertainActive
                };
                try_push(
                    &mut result.regions,
                    ConditionalRegion {
                        range: start..end,
                        activation,
                        omitted: counts[2] > 0,
                    },
                    &mut frame,
                )?;
                if activation == Activation::Uncertain && counts[2] > 0 {
                    let text = &source[start..end];
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        let offset = text.len() - text.trim_start().len();
                        try_push(
                            &mut result.omitted_text,
                            start + offset..start + offset + trimmed.len(),
                            &mut frame,
                        )?;
                    }
                }
            }
            for (count, delta) in counts.iter_mut().zip(delta) {
                *count += delta;
            }
            start = end;
        }
        let event_bytes = vec_bytes::<(usize, [i32; 3])>(events.capacity())?;
        drop(events);
        frame.release(event_bytes);
        frame.finish();
        Ok(result)
    }

    pub fn activation_at(&self, byte: usize) -> Activation {
        let index = self
            .regions
            .partition_point(|region| region.range.end <= byte);
        self.regions
            .get(index)
            .filter(|region| region.range.start <= byte)
            .map_or(Activation::CertainActive, |region| region.activation)
    }

    /// Whether activation of any authored text in this owner is unproven.
    pub fn has_uncertain_text(&self, range: Range<usize>) -> bool {
        let start = self
            .regions
            .partition_point(|region| region.range.end <= range.start);
        self.regions[start..]
            .iter()
            .take_while(|region| region.range.start < range.end)
            .any(|region| region.activation == Activation::Uncertain)
            || self.has_uncertain_omission(range)
    }

    pub fn has_uncertain_omission(&self, range: Range<usize>) -> bool {
        let index = self
            .omitted_text
            .partition_point(|text| text.end <= range.start);
        self.omitted_text
            .get(index)
            .is_some_and(|text| text.start < range.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

    struct Budget {
        live: usize,
        peak: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit.saturating_sub(self.live) {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            self.peak = self.peak.max(self.live);
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }

    #[test]
    fn projection_refusal_releases_all_scratch_and_preserves_overlaps() {
        let source = "abcdefghijklmnop";
        let input = [
            ConditionalRegion {
                range: 0..12,
                activation: Activation::Uncertain,
                omitted: true,
            },
            ConditionalRegion {
                range: 4..8,
                activation: Activation::DecidedInactive,
                omitted: true,
            },
            ConditionalRegion {
                range: 8..16,
                activation: Activation::CertainActive,
                omitted: false,
            },
        ];
        let mut budget = Budget {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        let result =
            ConditionalRegions::try_new(input.iter().cloned(), source, &mut budget).unwrap();
        assert_eq!(result.activation_at(2), Activation::Uncertain);
        assert_eq!(result.activation_at(6), Activation::DecidedInactive);
        assert_eq!(result.activation_at(10), Activation::Uncertain);
        assert_eq!(result.activation_at(14), Activation::CertainActive);
        assert!(result.has_uncertain_omission(0..4));
        let retained = vec_bytes::<ConditionalRegion>(result.regions.capacity()).unwrap()
            + vec_bytes::<Range<usize>>(result.omitted_text.capacity()).unwrap();
        let peak = budget.peak;
        assert_eq!(budget.live, retained);
        drop(result);
        budget.release(retained);
        for limit in 0..peak {
            let mut refused = Budget {
                live: 0,
                peak: 0,
                limit,
            };
            assert!(
                ConditionalRegions::try_new(input.iter().cloned(), source, &mut refused).is_err(),
                "limit {limit}"
            );
            assert_eq!(refused.live, 0, "limit {limit}");
        }
    }
}
