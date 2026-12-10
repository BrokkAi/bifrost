#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CharacterSet {
    pub ranges: Vec<(u32, u32)>,
}

impl CharacterSet {
    pub fn one(value: char) -> Self {
        Self::one_with_admission(
            value,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds")
    }

    pub fn one_with_admission(
        value: char,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let value = value as u32;
        Self::from_ranges_with_admission(&[(value, value)], admission)
    }

    pub fn from_ranges_with_admission(
        input: &[(u32, u32)],
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, reserve_array};
        use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
        let mut frame = AdmissionFrame::new(admission);
        reserve_array::<(u32, u32)>(input.len(), &mut frame)?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(input.len())
            .map_err(|_| MemoryBudgetExceeded {
                scope: MemoryBudgetScope::Request,
                attempted_bytes: input
                    .len()
                    .saturating_mul(std::mem::size_of::<(u32, u32)>()),
                live_bytes: 0,
                capacity_bytes: usize::MAX,
            })?;
        assert_eq!(
            ranges.capacity(),
            input.len(),
            "unexpected character-set growth"
        );
        ranges.extend_from_slice(input);
        frame.finish();
        Ok(Self { ranges })
    }

    pub fn clone_with_admission(
        &self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Self::from_ranges_with_admission(&self.ranges, admission)
    }

    pub fn any_except_newline() -> Self {
        Self::any_except_newline_with_admission(
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds")
    }

    pub fn any_except_newline_with_admission(
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Self::from_ranges_with_admission(&[(0, 9), (11, 0x10ffff)], admission)
    }

    pub fn complement(self) -> Self {
        self.complement_with_admission(
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds")
    }

    /// The consumed set's backing must already belong to `admission`.
    pub fn complement_with_admission(
        mut self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, try_push, vec_bytes};
        let input_bytes = vec_bytes::<(u32, u32)>(self.ranges.capacity())?;
        let result = {
            let mut frame = AdmissionFrame::new(admission);
            let result = (|| {
                let mut ranges = Vec::new();
                let mut next = 0u32;
                self.ranges.sort_unstable();
                for &(start, end) in &self.ranges {
                    if next < start {
                        try_push(&mut ranges, (next, start - 1), &mut frame)?;
                    }
                    next = end.saturating_add(1);
                    if next > 0x10ffff {
                        break;
                    }
                }
                if next <= 0x10ffff {
                    try_push(&mut ranges, (next, 0x10ffff), &mut frame)?;
                }
                Ok(Self { ranges })
            })();
            if result.is_ok() {
                frame.finish();
            }
            result
        };
        drop(self);
        admission.release(input_bytes);
        result
    }

    pub fn union_with(&mut self, other: &Self) {
        self.union_with_admission(
            other,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds");
    }

    /// Both the current backing and its growth must belong to `admission`.
    pub fn union_with_admission(
        &mut self,
        other: &Self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        crate::analyzer::structural::admission::reserve_vec(
            &mut self.ranges,
            other.ranges.len(),
            admission,
        )?;
        self.ranges.extend_from_slice(&other.ranges);
        self.normalize();
        Ok(())
    }

    fn normalize(&mut self) {
        self.ranges.sort_unstable();
        let mut retained = 0;
        for index in 0..self.ranges.len() {
            let (start, end) = self.ranges[index];
            if retained > 0 && start <= self.ranges[retained - 1].1.saturating_add(1) {
                self.ranges[retained - 1].1 = self.ranges[retained - 1].1.max(end);
            } else {
                self.ranges[retained] = (start, end);
                retained += 1;
            }
        }
        self.ranges.truncate(retained);
    }

    /// The characters of `self` that are not in `other`, as merged ranges.
    pub fn difference(&self, other: &Self) -> Self {
        self.difference_with_admission(
            other,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds")
    }

    pub fn difference_with_admission(
        &self,
        other: &Self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::AdmissionFrame;
        let mut frame = AdmissionFrame::new(admission);
        let mut merged = Self { ranges: Vec::new() };
        merged.union_with_admission(self, &mut frame)?;
        let mut excluded = merged.complement_with_admission(&mut frame)?;
        excluded.union_with_admission(other, &mut frame)?;
        let result = excluded.complement_with_admission(&mut frame)?;
        frame.finish();
        Ok(result)
    }

    pub fn intersects(&self, other: &Self) -> bool {
        self.ranges.iter().any(|(left_start, left_end)| {
            other
                .ranges
                .iter()
                .any(|(right_start, right_end)| left_start <= right_end && right_start <= left_end)
        })
    }

    pub fn contains(&self, character: char) -> bool {
        let value = character as u32;
        self.ranges
            .iter()
            .any(|(start, end)| *start <= value && value <= *end)
    }

    pub fn with_ascii_case_variants(mut self) -> Self {
        self.add_ascii_case_variants_with_admission(
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded character-set admission succeeds");
        self
    }

    pub fn add_ascii_case_variants_with_admission(
        &mut self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        for lower in 'a'..='z' {
            let upper = lower.to_ascii_uppercase();
            let missing = match (self.contains(lower), self.contains(upper)) {
                (true, false) => Some(upper),
                (false, true) => Some(lower),
                _ => None,
            };
            if let Some(character) = missing {
                let value = character as u32;
                crate::analyzer::structural::admission::try_push(
                    &mut self.ranges,
                    (value, value),
                    admission,
                )?;
                self.normalize();
            }
        }
        Ok(())
    }
}

pub(super) fn is_overly_broad_range(start: char, end: char) -> bool {
    let low = start as u32;
    let high = end as u32;
    let width = high.saturating_sub(low).saturating_add(1);
    if width < 10 {
        return false;
    }
    let alphanumeric = |character: char| character.is_ascii_alphanumeric();
    let wide_ascii = low < 128 && high < 128;
    let spans_letters = low <= 'Z' as u32 && high >= 'a' as u32;
    let spans_digits_to_letters = low <= '9' as u32 && high >= 'A' as u32;
    let has_non_alphanumeric_boundary = !alphanumeric(start) || !alphanumeric(end);
    let allowed = end == '~'
        || matches!(start, ' ' | '!')
        || start == '\0'
        || (start == '0' && end == '?')
        || (start == '@' && end == '_')
        || (start == '@' && end == 'Z');
    !allowed
        && (spans_letters
            || spans_digits_to_letters
            || (wide_ascii && has_non_alphanumeric_boundary))
}

pub(super) fn codeql_range_character_set(start: char, end: char) -> CharacterSet {
    codeql_range_character_set_admitted(
        start,
        end,
        &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
    )
    .expect("unbounded character-set admission succeeds")
}

pub(super) fn codeql_range_character_set_admitted(
    start: char,
    end: char,
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<CharacterSet, crate::execution_memory_budget::MemoryBudgetExceeded> {
    let codepoint = |character: char| {
        let value = character as u32;
        if value > 0xffff { 0xfffd } else { value }
    };
    let start = codepoint(start);
    let end = codepoint(end);
    if start <= end {
        CharacterSet::from_ranges_with_admission(&[(start, end)], admission)
    } else {
        Ok(CharacterSet { ranges: Vec::new() })
    }
}

pub fn single_character(set: &CharacterSet) -> Option<char> {
    let [(start, end)] = set.ranges.as_slice() else {
        return None;
    };
    (start == end).then(|| char::from_u32(*start)).flatten()
}
