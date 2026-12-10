use super::*;

fn allocation_overflow() -> crate::execution_memory_budget::MemoryBudgetExceeded {
    crate::execution_memory_budget::MemoryBudgetExceeded {
        scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
        attempted_bytes: usize::MAX,
        live_bytes: 0,
        capacity_bytes: usize::MAX,
    }
}

pub(super) fn try_deque_push<T>(
    queue: &mut VecDeque<T>,
    value: T,
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
    use crate::analyzer::structural::admission::vec_bytes;
    if queue.len() == queue.capacity() {
        let capacity = queue
            .capacity()
            .checked_mul(2)
            .ok_or_else(allocation_overflow)?
            .max(4);
        let old = vec_bytes::<T>(queue.capacity())?;
        let replacement = vec_bytes::<T>(capacity)?;
        admission.reserve(replacement)?;
        if queue.try_reserve_exact(capacity - queue.len()).is_err() {
            admission.release(replacement);
            return Err(allocation_overflow());
        }
        assert_eq!(queue.capacity(), capacity, "unexpected deque growth");
        admission.release(old);
    }
    queue.push_back(value);
    Ok(())
}

fn try_group_insert(
    groups: &mut HashSet<usize>,
    group: usize,
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
    if groups.contains(&group) {
        return Ok(());
    }
    if groups.len() == groups.capacity() {
        let old_capacity = groups.capacity();
        let capacity = match old_capacity {
            0 => Some(3),
            3 => Some(7),
            capacity => capacity.checked_mul(2),
        }
        .ok_or_else(allocation_overflow)?;
        let old = crate::allocation_size::hash_table_heap_bytes(
            old_capacity,
            std::mem::size_of::<usize>(),
        );
        let replacement =
            crate::allocation_size::hash_table_heap_bytes(capacity, std::mem::size_of::<usize>());
        if replacement == usize::MAX {
            return Err(allocation_overflow());
        }
        admission.reserve(replacement)?;
        if groups.try_reserve(1).is_err() {
            admission.release(replacement);
            return Err(allocation_overflow());
        }
        groups.insert(group);
        assert_eq!(groups.capacity(), capacity, "unexpected hash-set growth");
        admission.release(old);
    } else {
        groups.insert(group);
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub(super) struct NfaState {
    pub(super) epsilon: Vec<usize>,
    pub(super) transitions: Vec<(CharacterSet, usize)>,
    pub(super) capture_ends: Vec<usize>,
    /// Possessive exit: the first character consumed after leaving this state
    /// through epsilon edges is outside this set. Only the builder sets it, on
    /// states without transitions; `compile` lowers it before returning.
    pub(super) guard: Option<CharacterSet>,
}

#[derive(Debug, Clone)]
struct NfaFragment {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) states: Vec<usize>,
}

#[derive(Debug)]
pub struct RegexNfa {
    pub(super) states: Vec<NfaState>,
    pub(super) start: usize,
    pub(super) end: usize,
}

#[derive(Debug, Clone, Copy)]
pub enum NfaError {
    Unsupported,
    Budget,
}

#[derive(Debug)]
pub(super) enum NfaBuildStop {
    Nfa(NfaError),
    Memory(crate::execution_memory_budget::MemoryBudgetExceeded),
}

impl From<NfaError> for NfaBuildStop {
    fn from(error: NfaError) -> Self {
        Self::Nfa(error)
    }
}
impl From<crate::execution_memory_budget::MemoryBudgetExceeded> for NfaBuildStop {
    fn from(error: crate::execution_memory_budget::MemoryBudgetExceeded) -> Self {
        Self::Memory(error)
    }
}

fn clone_copy_slice<T: Copy>(
    values: &[T],
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<Vec<T>, crate::execution_memory_budget::MemoryBudgetExceeded> {
    let mut copy = Vec::new();
    crate::analyzer::structural::admission::reserve_vec(&mut copy, values.len(), admission)?;
    copy.extend_from_slice(values);
    Ok(copy)
}

fn clone_fragment_data(
    fragment: &NfaFragment,
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<NfaFragment, crate::execution_memory_budget::MemoryBudgetExceeded> {
    Ok(NfaFragment {
        start: fragment.start,
        end: fragment.end,
        states: clone_copy_slice(&fragment.states, admission)?,
    })
}

fn clone_state_data(
    state: &NfaState,
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<NfaState, crate::execution_memory_budget::MemoryBudgetExceeded> {
    use crate::analyzer::structural::admission::{reserve_vec, try_push};
    let epsilon = clone_copy_slice(&state.epsilon, admission)?;
    let capture_ends = clone_copy_slice(&state.capture_ends, admission)?;
    let guard = state
        .guard
        .as_ref()
        .map(|set| set.clone_with_admission(admission))
        .transpose()?;
    let mut transitions = Vec::new();
    reserve_vec(&mut transitions, state.transitions.len(), admission)?;
    for (set, target) in &state.transitions {
        let set = set.clone_with_admission(admission)?;
        try_push(&mut transitions, (set, *target), admission)?;
    }
    Ok(NfaState {
        epsilon,
        transitions,
        capture_ends,
        guard,
    })
}

fn admitted_branches(
    facts: &[Fact],
    children: &[usize],
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<Vec<Vec<usize>>, crate::execution_memory_budget::MemoryBudgetExceeded> {
    use crate::analyzer::structural::admission::try_push;
    let mut branches = Vec::new();
    try_push(&mut branches, Vec::new(), admission)?;
    for &child in children {
        if facts[child].kind == NormalizedKind::RegexAlternation {
            try_push(&mut branches, Vec::new(), admission)?;
        } else {
            try_push(
                branches.last_mut().expect("a regex sequence has a branch"),
                child,
                admission,
            )?;
        }
    }
    Ok(branches)
}

impl RegexNfa {
    pub fn compile(
        facts: &[Fact],
        root: usize,
        selected_branch: Option<usize>,
    ) -> Result<Self, NfaError> {
        Self::compile_admitted(
            facts,
            root,
            selected_branch,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA compilation admission succeeds")
    }

    /// Transfer the resulting NFA's retained backing to the caller on success.
    pub fn compile_admitted(
        facts: &[Fact],
        root: usize,
        selected_branch: Option<usize>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<Self, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::AdmissionFrame;
        let mut frame = AdmissionFrame::new(admission);
        match Self::compile_inner(facts, root, selected_branch, &mut frame) {
            Ok(nfa) => {
                let bytes = nfa.retained_bytes()?;
                frame.transfer(bytes);
                Ok(Ok(nfa))
            }
            Err(NfaBuildStop::Nfa(error)) => Ok(Err(error)),
            Err(NfaBuildStop::Memory(error)) => Err(error),
        }
    }

    fn retained_bytes(
        &self,
    ) -> Result<usize, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::vec_bytes;
        let mut bytes = vec_bytes::<NfaState>(self.states.capacity())?;
        for state in &self.states {
            for item in [
                vec_bytes::<usize>(state.epsilon.capacity())?,
                vec_bytes::<(CharacterSet, usize)>(state.transitions.capacity())?,
                vec_bytes::<usize>(state.capture_ends.capacity())?,
            ] {
                bytes = bytes.checked_add(item).ok_or_else(allocation_overflow)?;
            }
            for (set, _) in &state.transitions {
                bytes = bytes
                    .checked_add(vec_bytes::<(u32, u32)>(set.ranges.capacity())?)
                    .ok_or_else(allocation_overflow)?;
            }
            if let Some(set) = &state.guard {
                bytes = bytes
                    .checked_add(vec_bytes::<(u32, u32)>(set.ranges.capacity())?)
                    .ok_or_else(allocation_overflow)?;
            }
        }
        Ok(bytes)
    }

    fn compile_inner(
        facts: &[Fact],
        root: usize,
        selected_branch: Option<usize>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, NfaBuildStop> {
        use crate::analyzer::structural::admission::{reserve_vec, try_push};
        let mut children = Vec::<Vec<usize>>::new();
        reserve_vec(&mut children, facts.len(), admission)?;
        children.resize_with(facts.len(), Vec::new);
        for (id, fact) in facts.iter().enumerate() {
            if let Some(parent) = fact.parent {
                try_push(&mut children[parent], id, admission)?;
            }
        }
        let mut capture_ids = Vec::new();
        reserve_vec(&mut capture_ids, facts.len(), admission)?;
        capture_ids.resize(facts.len(), None);
        let mut next_capture = 1;
        for (id, fact) in facts.iter().enumerate() {
            if fact.kind == NormalizedKind::RegexGroup
                && matches!(
                    fact.construct.as_deref(),
                    Some("capturing" | "named-capturing")
                )
            {
                capture_ids[id] = Some(next_capture);
                next_capture += 1;
            }
        }
        let mut builder = NfaBuilder {
            facts,
            children,
            selected_branch: selected_branch.map(|branch| (root, branch)),
            capture_ids: &capture_ids,
            states: Vec::new(),
            admission,
        };
        let mut fragments = Vec::new();
        reserve_vec(&mut fragments, facts.len(), builder.admission)?;
        fragments.resize_with(facts.len(), || None);
        let mut stack = Vec::new();
        try_push(&mut stack, (root, false), builder.admission)?;
        while let Some((id, expanded)) = stack.pop() {
            if fragments[id].is_some() {
                continue;
            }
            if expanded {
                fragments[id] = Some(builder.compile_fact(id, &fragments)?);
                continue;
            }
            try_push(&mut stack, (id, true), builder.admission)?;
            for &dependency in builder.children[id].iter().rev() {
                let include = match builder.facts[id].kind {
                    NormalizedKind::RegexPattern | NormalizedKind::RegexGroup => {
                        builder.facts[dependency].kind == NormalizedKind::RegexSequence
                    }
                    NormalizedKind::RegexSequence => !matches!(
                        builder.facts[dependency].kind,
                        NormalizedKind::RegexAlternation | NormalizedKind::RegexQuantifier
                    ),
                    _ => false,
                };
                if include {
                    try_push(&mut stack, (dependency, false), builder.admission)?;
                }
            }
        }
        let fragment = fragments[root].take().ok_or(NfaError::Unsupported)?;
        builder.lower_possessive_guards(fragment.end)?;
        Ok(Self {
            states: builder.states,
            start: fragment.start,
            end: fragment.end,
        })
    }

    pub fn match_prefix_capture_groups(&self, sample: &str) -> (bool, HashSet<usize>) {
        self.match_prefix_capture_groups_admitted(
            sample,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA match admission succeeds")
    }

    /// Transfer the returned capture-set charge to the caller on success;
    /// all matching scratch is released before returning.
    pub fn match_prefix_capture_groups_admitted(
        &self,
        sample: &str,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(bool, HashSet<usize>), crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, reserve_vec, try_push};
        let mut frame = AdmissionFrame::new(admission);
        let (matched, groups) = {
            let mut chars = Vec::new();
            reserve_vec(&mut chars, sample.chars().count(), &mut frame)?;
            chars.extend(sample.chars());
            let width = chars.len().checked_add(1).ok_or_else(allocation_overflow)?;
            let nodes = self
                .states
                .len()
                .checked_mul(width)
                .ok_or_else(allocation_overflow)?;
            let node_id = |state: usize, position: usize| state * width + position;
            let mut reachable = Vec::new();
            reserve_vec(&mut reachable, nodes, &mut frame)?;
            reachable.resize(nodes, false);
            let mut reverse = Vec::<Vec<usize>>::new();
            reserve_vec(&mut reverse, nodes, &mut frame)?;
            reverse.resize_with(nodes, Vec::new);
            let start = node_id(self.start, 0);
            reachable[start] = true;
            let mut pending = VecDeque::new();
            try_deque_push(&mut pending, start, &mut frame)?;
            while let Some(node) = pending.pop_front() {
                let state = node / width;
                let position = node % width;
                let successors = self.states[state]
                    .epsilon
                    .iter()
                    .map(|&target| node_id(target, position))
                    .chain(
                        self.states[state]
                            .transitions
                            .iter()
                            .filter(|(set, _)| {
                                chars
                                    .get(position)
                                    .is_some_and(|character| set.contains(*character))
                            })
                            .map(|(_, target)| node_id(*target, position + 1)),
                    );
                for successor in successors {
                    try_push(&mut reverse[successor], node, &mut frame)?;
                    if !std::mem::replace(&mut reachable[successor], true) {
                        try_deque_push(&mut pending, successor, &mut frame)?;
                    }
                }
            }

            if !(0..width).any(|position| reachable[node_id(self.end, position)]) {
                return Ok((false, HashSet::new()));
            }
            let mut reaches_accept = Vec::new();
            reserve_vec(&mut reaches_accept, nodes, &mut frame)?;
            reaches_accept.resize(nodes, false);
            let mut matched = false;
            for position in 0..width {
                let node = node_id(self.end, position);
                if reachable[node] {
                    matched = true;
                    reaches_accept[node] = true;
                    try_deque_push(&mut pending, node, &mut frame)?;
                }
            }
            while let Some(node) = pending.pop_front() {
                for &previous in &reverse[node] {
                    if !std::mem::replace(&mut reaches_accept[previous], true) {
                        try_deque_push(&mut pending, previous, &mut frame)?;
                    }
                }
            }
            let mut groups = HashSet::new();
            for (state, entry) in self.states.iter().enumerate() {
                if (0..width).any(|position| {
                    let node = node_id(state, position);
                    reachable[node] && reaches_accept[node]
                }) {
                    for &group in &entry.capture_ends {
                        try_group_insert(&mut groups, group, &mut frame)?;
                    }
                }
            }
            (matched, groups)
        };
        let group_bytes = crate::allocation_size::hash_table_heap_bytes(
            groups.capacity(),
            std::mem::size_of::<usize>(),
        );
        frame.transfer(group_bytes);
        Ok((matched, groups))
    }

    #[cfg(test)]
    pub(super) fn intersects_on_nonempty_string(
        &self,
        other: &Self,
        remaining_budget: &mut usize,
    ) -> Result<bool, NfaError> {
        self.intersects_on_nonempty_string_admitted(
            other,
            remaining_budget,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA product admission succeeds")
    }

    pub(super) fn intersects_on_nonempty_string_admitted(
        &self,
        other: &Self,
        remaining_budget: &mut usize,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<bool, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, try_insert_set};
        let mut frame = AdmissionFrame::new(admission);
        let mut pending = VecDeque::new();
        try_deque_push(&mut pending, (self.start, other.start, false), &mut frame)?;
        let mut seen = crate::hash::HashSet::default();
        while let Some((left, right, consumed)) = pending.pop_front() {
            if !try_insert_set(&mut seen, (left, right, consumed), &mut frame)? {
                continue;
            }
            if *remaining_budget == 0 {
                return Ok(Err(NfaError::Budget));
            }
            *remaining_budget -= 1;
            if consumed && left == self.end && right == other.end {
                return Ok(Ok(true));
            }
            for &target in &self.states[left].epsilon {
                try_deque_push(&mut pending, (target, right, consumed), &mut frame)?;
            }
            for &target in &other.states[right].epsilon {
                try_deque_push(&mut pending, (left, target, consumed), &mut frame)?;
            }
            for (left_set, left_target) in &self.states[left].transitions {
                for (right_set, right_target) in &other.states[right].transitions {
                    if left_set.intersects(right_set) {
                        try_deque_push(
                            &mut pending,
                            (*left_target, *right_target, true),
                            &mut frame,
                        )?;
                    }
                }
            }
        }
        Ok(Ok(false))
    }

    #[cfg(test)]
    pub(super) fn has_repartitioned_prefix(
        &self,
        longer: &Self,
        repeated: &Self,
        remaining_budget: &mut usize,
    ) -> Result<bool, NfaError> {
        self.has_repartitioned_prefix_admitted(
            longer,
            repeated,
            remaining_budget,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA repartition admission succeeds")
    }

    pub(super) fn has_repartitioned_prefix_admitted(
        &self,
        longer: &Self,
        repeated: &Self,
        remaining_budget: &mut usize,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<bool, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, try_insert_set};
        let mut frame = AdmissionFrame::new(admission);
        // Find a non-empty common prefix accepted by `self` while `longer`
        // continues, then require that continuation to match the repeated
        // alternation. This catches ambiguous partitions such as `__|.`.
        let mut pending = VecDeque::new();
        try_deque_push(
            &mut pending,
            (0u8, self.start, longer.start, false),
            &mut frame,
        )?;
        let mut seen = crate::hash::HashSet::default();
        while let Some((phase, left, right, consumed)) = pending.pop_front() {
            if !try_insert_set(&mut seen, (phase, left, right, consumed), &mut frame)? {
                continue;
            }
            if *remaining_budget == 0 {
                return Ok(Err(NfaError::Budget));
            }
            *remaining_budget -= 1;
            if phase == 0 {
                if consumed && left == self.end {
                    try_deque_push(&mut pending, (1, right, repeated.start, false), &mut frame)?;
                }
                for &target in &self.states[left].epsilon {
                    try_deque_push(&mut pending, (0, target, right, consumed), &mut frame)?;
                }
                for &target in &longer.states[right].epsilon {
                    try_deque_push(&mut pending, (0, left, target, consumed), &mut frame)?;
                }
                for (left_set, left_target) in &self.states[left].transitions {
                    for (right_set, right_target) in &longer.states[right].transitions {
                        if left_set.intersects(right_set) {
                            try_deque_push(
                                &mut pending,
                                (0, *left_target, *right_target, true),
                                &mut frame,
                            )?;
                        }
                    }
                }
            } else {
                if consumed && left == longer.end && right == repeated.end {
                    return Ok(Ok(true));
                }
                for &target in &longer.states[left].epsilon {
                    try_deque_push(&mut pending, (1, target, right, consumed), &mut frame)?;
                }
                for &target in &repeated.states[right].epsilon {
                    try_deque_push(&mut pending, (1, left, target, consumed), &mut frame)?;
                }
                for (longer_set, longer_target) in &longer.states[left].transitions {
                    for (repeated_set, repeated_target) in &repeated.states[right].transitions {
                        if longer_set.intersects(repeated_set) {
                            try_deque_push(
                                &mut pending,
                                (1, *longer_target, *repeated_target, true),
                                &mut frame,
                            )?;
                        }
                    }
                }
            }
        }
        Ok(Ok(false))
    }

    #[cfg(test)]
    pub(super) fn has_pumpable_fork(&self, remaining_budget: &mut usize) -> Result<bool, NfaError> {
        self.has_pumpable_fork_admitted(
            remaining_budget,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA fork admission succeeds")
    }

    pub(super) fn has_pumpable_fork_admitted(
        &self,
        remaining_budget: &mut usize,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<bool, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::AdmissionFrame;
        let mut frame = AdmissionFrame::new(admission);
        let epsilon_closures = self.epsilon_closures_admitted(&mut frame)?;
        for fork in 0..self.states.len() {
            let mut outgoing = epsilon_closures[fork].iter().flat_map(|&source| {
                self.states[source]
                    .transitions
                    .iter()
                    .map(move |(set, target)| (source, set, *target))
            });
            while let Some((left_source, left_set, left_target)) = outgoing.next() {
                for (right_source, right_set, right_target) in outgoing.clone() {
                    if *remaining_budget == 0 {
                        return Ok(Err(NfaError::Budget));
                    }
                    *remaining_budget -= 1;
                    if left_source == right_source
                        && left_target == right_target
                        && left_set.ranges == right_set.ranges
                    {
                        continue;
                    }
                    if !left_set.intersects(right_set) {
                        continue;
                    }
                    match self.product_reaches_fork_admitted(
                        (left_target, right_target),
                        fork,
                        &epsilon_closures,
                        remaining_budget,
                        &mut frame,
                    )? {
                        Ok(true) => return Ok(Ok(true)),
                        Ok(false) => {}
                        Err(error) => return Ok(Err(error)),
                    }
                }
            }
        }
        Ok(Ok(false))
    }

    #[cfg(test)]
    pub(super) fn epsilon_closures(&self) -> Vec<Vec<usize>> {
        self.epsilon_closures_admitted(
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA closure admission succeeds")
    }

    /// On success transfers the output vector and each nested closure charge
    /// to the caller; temporary worklists are released before returning.
    pub(super) fn epsilon_closures_admitted(
        &self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Vec<Vec<usize>>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{
            AdmissionFrame, reserve_vec, try_push, vec_bytes,
        };
        assert!(self.states.len() <= MAX_NFA_STATES, "NFA state bound");
        let mut frame = AdmissionFrame::new(admission);
        let mut closures = Vec::new();
        reserve_vec(&mut closures, self.states.len(), &mut frame)?;
        for start in 0..self.states.len() {
            let mut scratch = AdmissionFrame::new(&mut frame);
            let mut seen = [false; MAX_NFA_STATES];
            let mut pending = Vec::new();
            try_push(&mut pending, start, &mut scratch)?;
            let mut closure = Vec::new();
            while let Some(state) = pending.pop() {
                if std::mem::replace(&mut seen[state], true) {
                    continue;
                }
                try_push(&mut closure, state, &mut scratch)?;
                reserve_vec(&mut pending, self.states[state].epsilon.len(), &mut scratch)?;
                pending.extend(self.states[state].epsilon.iter().copied());
            }
            let closure_bytes = vec_bytes::<usize>(closure.capacity())?;
            drop(pending);
            scratch.transfer(closure_bytes);
            closures.push(closure);
        }
        frame.finish();
        Ok(closures)
    }

    #[cfg(test)]
    pub(super) fn product_reaches_fork(
        &self,
        start: (usize, usize),
        fork: usize,
        epsilon_closures: &[Vec<usize>],
        remaining_budget: &mut usize,
    ) -> Result<bool, NfaError> {
        self.product_reaches_fork_admitted(
            start,
            fork,
            epsilon_closures,
            remaining_budget,
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA fork-product admission succeeds")
    }

    pub(super) fn product_reaches_fork_admitted(
        &self,
        start: (usize, usize),
        fork: usize,
        epsilon_closures: &[Vec<usize>],
        remaining_budget: &mut usize,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<bool, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, try_insert_set};
        let mut frame = AdmissionFrame::new(admission);
        let canonical = |(left, right): (usize, usize)| {
            if left <= right {
                (left, right)
            } else {
                (right, left)
            }
        };
        let mut pending = VecDeque::new();
        try_deque_push(&mut pending, canonical(start), &mut frame)?;
        let mut seen = crate::hash::HashSet::default();
        while let Some((left, right)) = pending.pop_front() {
            if (left, right) == (fork, fork) {
                return Ok(Ok(true));
            }
            if !try_insert_set(&mut seen, (left, right), &mut frame)? {
                continue;
            }
            for &left_source in &epsilon_closures[left] {
                for (left_set, left_target) in &self.states[left_source].transitions {
                    for &right_source in &epsilon_closures[right] {
                        for (right_set, right_target) in &self.states[right_source].transitions {
                            if *remaining_budget == 0 {
                                return Ok(Err(NfaError::Budget));
                            }
                            *remaining_budget -= 1;
                            if left_set.intersects(right_set) {
                                try_deque_push(
                                    &mut pending,
                                    canonical((*left_target, *right_target)),
                                    &mut frame,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        Ok(Ok(false))
    }

    /// Repeats the automaton one or more times. Possessive guards were lowered
    /// against the old end, so a guard does not constrain the next repetition:
    /// the closure may accept more ambiguous paths than the dialect does.
    #[cfg(test)]
    pub(super) fn positive_closure(self) -> Result<Self, NfaError> {
        self.positive_closure_admitted(
            &mut crate::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded NFA closure admission succeeds")
    }

    /// The consumed automaton's backing must belong to `admission`.
    pub(super) fn positive_closure_admitted(
        mut self,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Result<Self, NfaError>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{reserve_vec, try_push};
        if self.states.len().saturating_add(2) > MAX_NFA_STATES {
            let bytes = self.retained_bytes()?;
            drop(self);
            admission.release(bytes);
            return Ok(Err(NfaError::Budget));
        }
        let original_start = self.start;
        let original_end = self.end;
        let start = self.states.len();
        let end = start + 1;
        let result = (|| {
            reserve_vec(&mut self.states, 2, admission)?;
            self.states.push(NfaState::default());
            self.states.push(NfaState::default());
            try_push(&mut self.states[start].epsilon, original_start, admission)?;
            reserve_vec(&mut self.states[original_end].epsilon, 2, admission)?;
            self.states[original_end]
                .epsilon
                .extend([end, original_start]);
            Ok::<(), crate::execution_memory_budget::MemoryBudgetExceeded>(())
        })();
        if let Err(error) = result {
            let bytes = self.retained_bytes()?;
            drop(self);
            admission.release(bytes);
            return Err(error);
        }
        self.start = start;
        self.end = end;
        Ok(Ok(self))
    }
}

pub(super) struct NfaBuilder<'a, 'admission> {
    pub(super) facts: &'a [Fact],
    pub(super) children: Vec<Vec<usize>>,
    pub(super) selected_branch: Option<(usize, usize)>,
    pub(super) capture_ids: &'a [Option<usize>],
    pub(super) states: Vec<NfaState>,
    pub(super) admission:
        &'admission mut dyn crate::analyzer::structural::admission::StructuralAdmission,
}

impl NfaBuilder<'_, '_> {
    fn compile_fact(
        &mut self,
        id: usize,
        fragments: &[Option<NfaFragment>],
    ) -> Result<NfaFragment, NfaBuildStop> {
        let fact = &self.facts[id];
        let kind = fact.kind;
        let is_comment = fact.construct.as_deref() == Some("comment");
        let base = match kind {
            NormalizedKind::RegexPattern | NormalizedKind::RegexGroup => {
                if is_comment {
                    self.empty_fragment()?
                } else if kind == NormalizedKind::RegexGroup
                    && fact
                        .construct
                        .as_deref()
                        .is_some_and(|construct| construct.starts_with("look"))
                {
                    return Err(NfaError::Unsupported.into());
                } else {
                    let sequence = self.children[id]
                        .iter()
                        .copied()
                        .find(|child| self.facts[*child].kind == NormalizedKind::RegexSequence)
                        .ok_or(NfaError::Unsupported)?;
                    clone_fragment_data(
                        fragments[sequence].as_ref().ok_or(NfaError::Unsupported)?,
                        self.admission,
                    )?
                }
            }
            NormalizedKind::RegexSequence => self.compile_sequence(id, fragments)?,
            NormalizedKind::RegexAnchor => return Err(NfaError::Unsupported.into()),
            NormalizedKind::RegexLiteral
            | NormalizedKind::RegexWildcard
            | NormalizedKind::RegexCharacterClass
            | NormalizedKind::RegexCharacterRange
            | NormalizedKind::RegexEscape => {
                let set = fact
                    .first_set
                    .as_ref()
                    .ok_or(NfaError::Unsupported)?
                    .clone_with_admission(self.admission)?;
                self.character_fragment(set)?
            }
            _ => return Err(NfaError::Unsupported.into()),
        };
        let base = if let Some(capture) = self.capture_ids[id] {
            self.capture_group(base, capture)?
        } else {
            base
        };
        self.apply_quantifier(id, base)
    }

    fn capture_group(
        &mut self,
        mut inner: NfaFragment,
        capture: usize,
    ) -> Result<NfaFragment, NfaBuildStop> {
        let start = self.new_state()?;
        let end = self.new_state()?;
        use crate::analyzer::structural::admission::{reserve_vec, try_push};
        try_push(&mut self.states[start].epsilon, inner.start, self.admission)?;
        try_push(&mut self.states[inner.end].epsilon, end, self.admission)?;
        try_push(&mut self.states[end].capture_ends, capture, self.admission)?;
        reserve_vec(&mut inner.states, 2, self.admission)?;
        inner.states.extend([start, end]);
        inner.start = start;
        inner.end = end;
        Ok(inner)
    }

    fn compile_sequence(
        &mut self,
        sequence: usize,
        fragments: &[Option<NfaFragment>],
    ) -> Result<NfaFragment, NfaBuildStop> {
        use crate::analyzer::structural::admission::try_push;
        let branches = admitted_branches(self.facts, &self.children[sequence], self.admission)?;
        let mut compiled = Vec::new();
        for terms in branches {
            let mut term_fragments = Vec::new();
            for child in terms {
                if self.facts[child].kind != NormalizedKind::RegexQuantifier {
                    let fragment = clone_fragment_data(
                        fragments[child].as_ref().ok_or(NfaError::Unsupported)?,
                        self.admission,
                    )?;
                    try_push(&mut term_fragments, fragment, self.admission)?;
                }
            }
            let fragment = self.concatenate(term_fragments)?;
            try_push(&mut compiled, fragment, self.admission)?;
        }
        if let Some((selected_sequence, selected_index)) = self.selected_branch
            && selected_sequence == sequence
        {
            return Ok(clone_fragment_data(
                compiled.get(selected_index).ok_or(NfaError::Unsupported)?,
                self.admission,
            )?);
        }
        self.alternate(compiled)
    }

    fn apply_quantifier(
        &mut self,
        id: usize,
        base: NfaFragment,
    ) -> Result<NfaFragment, NfaBuildStop> {
        let Some(quantifier_id) = self.children[id]
            .iter()
            .copied()
            .find(|child| self.facts[*child].kind == NormalizedKind::RegexQuantifier)
        else {
            return Ok(base);
        };
        let quantifier = self.facts[quantifier_id]
            .quantifier
            .ok_or(NfaError::Unsupported)?;
        if quantifier.minimum > MAX_NFA_REPEAT
            || quantifier
                .maximum
                .is_some_and(|maximum| maximum > MAX_NFA_REPEAT)
        {
            return Err(NfaError::Budget.into());
        }
        // A possessive repetition never gives back what it consumed, so it
        // stops early only where the next character cannot repeat it. That is
        // a character-set guard when one repetition consumes one character
        // from a known set; other possessive bodies are not modeled.
        let guard = if quantifier.possessive {
            let body = &self.facts[id];
            if !matches!(
                body.kind,
                NormalizedKind::RegexLiteral
                    | NormalizedKind::RegexWildcard
                    | NormalizedKind::RegexCharacterClass
                    | NormalizedKind::RegexCharacterRange
                    | NormalizedKind::RegexEscape
            ) {
                return Err(NfaError::Unsupported.into());
            }
            Some(
                body.first_set
                    .as_ref()
                    .ok_or(NfaError::Unsupported)?
                    .clone_with_admission(self.admission)?,
            )
        } else {
            None
        };
        let mut result = if quantifier.minimum == 0 {
            self.empty_fragment()?
        } else {
            clone_fragment_data(&base, self.admission)?
        };
        let mut copies = Vec::new();
        for _ in 1..quantifier.minimum {
            let copy = self.clone_fragment(&base)?;
            crate::analyzer::structural::admission::try_push(&mut copies, copy, self.admission)?;
        }
        let unbounded = match quantifier.maximum {
            Some(maximum) => {
                for _ in quantifier.minimum..maximum {
                    let clone = self.clone_fragment(&base)?;
                    let copy_guard = guard
                        .as_ref()
                        .map(|set| set.clone_with_admission(self.admission))
                        .transpose()?;
                    let optional = self.optional(clone, copy_guard)?;
                    crate::analyzer::structural::admission::try_push(
                        &mut copies,
                        optional,
                        self.admission,
                    )?;
                }
                None
            }
            None => {
                let clone = self.clone_fragment(&base)?;
                Some(self.star(clone, guard)?)
            }
        };
        for copy in copies {
            let mut pair = Vec::new();
            crate::analyzer::structural::admission::try_push(&mut pair, result, self.admission)?;
            crate::analyzer::structural::admission::try_push(&mut pair, copy, self.admission)?;
            result = self.concatenate(pair)?;
        }
        if let Some(unbounded) = unbounded {
            let mut pair = Vec::new();
            crate::analyzer::structural::admission::try_push(&mut pair, result, self.admission)?;
            crate::analyzer::structural::admission::try_push(&mut pair, unbounded, self.admission)?;
            result = self.concatenate(pair)?;
        }
        Ok(result)
    }

    /// Replaces each guarded state's epsilon edges with copies of the states
    /// they reach, whose transitions exclude the guard. A copy accumulates
    /// the guards of guarded states it passes, and `end` stands for whatever
    /// follows the compiled root, which a guard here cannot see.
    fn lower_possessive_guards(&mut self, end: usize) -> Result<(), NfaBuildStop> {
        debug_assert!(
            self.states[end].epsilon.is_empty() && self.states[end].transitions.is_empty(),
            "the root end has no successors while compiling"
        );
        let original_states = self.states.len();
        let mut copies = crate::hash::HashMap::default();
        let mut pending = Vec::new();
        for state in 0..original_states {
            let Some(guard) = self.states[state].guard.take() else {
                continue;
            };
            debug_assert!(self.states[state].transitions.is_empty());
            let successors = std::mem::take(&mut self.states[state].epsilon);
            for successor in successors {
                let copy = self.guarded_copy(successor, &guard, end, &mut copies, &mut pending)?;
                crate::analyzer::structural::admission::try_push(
                    &mut self.states[state].epsilon,
                    copy,
                    self.admission,
                )?;
            }
            while let Some((original, copy, exclusion)) = pending.pop() {
                let original = clone_state_data(&self.states[original], self.admission)?;
                let mut after = exclusion.clone_with_admission(self.admission)?;
                if let Some(guard) = &original.guard {
                    after.union_with_admission(guard, self.admission)?;
                }
                for (set, target) in original.transitions {
                    let allowed = set.difference_with_admission(&exclusion, self.admission)?;
                    if !allowed.ranges.is_empty() {
                        crate::analyzer::structural::admission::try_push(
                            &mut self.states[copy].transitions,
                            (allowed, target),
                            self.admission,
                        )?;
                    }
                }
                self.states[copy].capture_ends = original.capture_ends;
                for successor in original.epsilon {
                    let successor =
                        self.guarded_copy(successor, &after, end, &mut copies, &mut pending)?;
                    crate::analyzer::structural::admission::try_push(
                        &mut self.states[copy].epsilon,
                        successor,
                        self.admission,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn guarded_copy(
        &mut self,
        original: usize,
        exclusion: &CharacterSet,
        end: usize,
        copies: &mut crate::hash::HashMap<(usize, CharacterSet), usize>,
        pending: &mut Vec<(usize, usize, CharacterSet)>,
    ) -> Result<usize, NfaBuildStop> {
        if original == end {
            return Ok(end);
        }
        let key_set = exclusion.clone_with_admission(self.admission)?;
        let key_bytes = crate::analyzer::structural::admission::vec_bytes::<(u32, u32)>(
            key_set.ranges.capacity(),
        )?;
        let key = (original, key_set);
        if let Some(&copy) = copies.get(&key) {
            drop(key);
            self.admission.release(key_bytes);
            return Ok(copy);
        }
        let copy = self.new_state()?;
        crate::analyzer::structural::admission::try_insert(copies, key, copy, self.admission)?;
        let pending_exclusion = exclusion.clone_with_admission(self.admission)?;
        crate::analyzer::structural::admission::try_push(
            pending,
            (original, copy, pending_exclusion),
            self.admission,
        )?;
        Ok(copy)
    }

    pub(super) fn new_state(&mut self) -> Result<usize, NfaBuildStop> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(NfaError::Budget.into());
        }
        let state = self.states.len();
        crate::analyzer::structural::admission::try_push(
            &mut self.states,
            NfaState::default(),
            self.admission,
        )?;
        Ok(state)
    }

    fn empty_fragment(&mut self) -> Result<NfaFragment, NfaBuildStop> {
        let start = self.new_state()?;
        let end = self.new_state()?;
        crate::analyzer::structural::admission::try_push(
            &mut self.states[start].epsilon,
            end,
            self.admission,
        )?;
        let states = clone_copy_slice(&[start, end], self.admission)?;
        Ok(NfaFragment { start, end, states })
    }

    fn character_fragment(&mut self, set: CharacterSet) -> Result<NfaFragment, NfaBuildStop> {
        let start = self.new_state()?;
        let end = self.new_state()?;
        crate::analyzer::structural::admission::try_push(
            &mut self.states[start].transitions,
            (set, end),
            self.admission,
        )?;
        let states = clone_copy_slice(&[start, end], self.admission)?;
        Ok(NfaFragment { start, end, states })
    }

    fn concatenate(
        &mut self,
        mut fragments: Vec<NfaFragment>,
    ) -> Result<NfaFragment, NfaBuildStop> {
        let Some(mut result) = fragments.pop() else {
            return self.empty_fragment();
        };
        while let Some(next) = fragments.pop() {
            crate::analyzer::structural::admission::try_push(
                &mut self.states[next.end].epsilon,
                result.start,
                self.admission,
            )?;
            result.start = next.start;
            crate::analyzer::structural::admission::reserve_vec(
                &mut result.states,
                next.states.len(),
                self.admission,
            )?;
            result.states.extend(next.states);
        }
        Ok(result)
    }

    fn alternate(&mut self, fragments: Vec<NfaFragment>) -> Result<NfaFragment, NfaBuildStop> {
        if fragments.len() == 1 {
            return Ok(fragments
                .into_iter()
                .next()
                .expect("one alternative exists"));
        }
        let start = self.new_state()?;
        let end = self.new_state()?;
        let mut states = clone_copy_slice(&[start, end], self.admission)?;
        for fragment in fragments {
            crate::analyzer::structural::admission::try_push(
                &mut self.states[start].epsilon,
                fragment.start,
                self.admission,
            )?;
            crate::analyzer::structural::admission::try_push(
                &mut self.states[fragment.end].epsilon,
                end,
                self.admission,
            )?;
            crate::analyzer::structural::admission::reserve_vec(
                &mut states,
                fragment.states.len(),
                self.admission,
            )?;
            states.extend(fragment.states);
        }
        Ok(NfaFragment { start, end, states })
    }

    /// `guard` constrains the skip edge of a possessive optional copy.
    fn optional(
        &mut self,
        inner: NfaFragment,
        guard: Option<CharacterSet>,
    ) -> Result<NfaFragment, NfaBuildStop> {
        let start = self.new_state()?;
        let end = self.new_state()?;
        let mut states = clone_copy_slice(&[start, end], self.admission)?;
        let skip = self.exit(end, guard, &mut states)?;
        crate::analyzer::structural::admission::reserve_vec(
            &mut self.states[start].epsilon,
            2,
            self.admission,
        )?;
        self.states[start].epsilon.extend([skip, inner.start]);
        crate::analyzer::structural::admission::try_push(
            &mut self.states[inner.end].epsilon,
            end,
            self.admission,
        )?;
        crate::analyzer::structural::admission::reserve_vec(
            &mut states,
            inner.states.len(),
            self.admission,
        )?;
        states.extend(inner.states);
        Ok(NfaFragment { start, end, states })
    }

    /// `guard` constrains the exit edges of a possessive loop.
    fn star(
        &mut self,
        inner: NfaFragment,
        guard: Option<CharacterSet>,
    ) -> Result<NfaFragment, NfaBuildStop> {
        let start = self.new_state()?;
        let end = self.new_state()?;
        let mut states = clone_copy_slice(&[start, end], self.admission)?;
        let exit = self.exit(end, guard, &mut states)?;
        crate::analyzer::structural::admission::reserve_vec(
            &mut self.states[start].epsilon,
            2,
            self.admission,
        )?;
        self.states[start].epsilon.extend([exit, inner.start]);
        crate::analyzer::structural::admission::reserve_vec(
            &mut self.states[inner.end].epsilon,
            2,
            self.admission,
        )?;
        self.states[inner.end].epsilon.extend([exit, inner.start]);
        crate::analyzer::structural::admission::reserve_vec(
            &mut states,
            inner.states.len(),
            self.admission,
        )?;
        states.extend(inner.states);
        Ok(NfaFragment { start, end, states })
    }

    /// The state an exit edge targets: `end` itself, or a guarded state
    /// leading to it.
    fn exit(
        &mut self,
        end: usize,
        guard: Option<CharacterSet>,
        states: &mut Vec<usize>,
    ) -> Result<usize, NfaBuildStop> {
        let Some(guard) = guard else {
            return Ok(end);
        };
        let exit = self.new_state()?;
        self.states[exit].guard = Some(guard);
        crate::analyzer::structural::admission::try_push(
            &mut self.states[exit].epsilon,
            end,
            self.admission,
        )?;
        crate::analyzer::structural::admission::try_push(states, exit, self.admission)?;
        Ok(exit)
    }

    fn clone_fragment(&mut self, fragment: &NfaFragment) -> Result<NfaFragment, NfaBuildStop> {
        let mut remap = [usize::MAX; MAX_NFA_STATES];
        for &old in &fragment.states {
            remap[old] = self.new_state()?;
        }
        for &old in &fragment.states {
            let new = remap[old];
            let old_state = clone_state_data(&self.states[old], self.admission)?;
            self.states[new].capture_ends = old_state.capture_ends;
            self.states[new].guard = old_state.guard;
            for target in old_state.epsilon {
                let Some(mapped) = remap
                    .get(target)
                    .copied()
                    .filter(|&mapped| mapped != usize::MAX)
                else {
                    return Err(NfaError::Unsupported.into());
                };
                crate::analyzer::structural::admission::try_push(
                    &mut self.states[new].epsilon,
                    mapped,
                    self.admission,
                )?;
            }
            for (set, target) in old_state.transitions {
                let Some(mapped) = remap
                    .get(target)
                    .copied()
                    .filter(|&mapped| mapped != usize::MAX)
                else {
                    return Err(NfaError::Unsupported.into());
                };
                crate::analyzer::structural::admission::try_push(
                    &mut self.states[new].transitions,
                    (set, mapped),
                    self.admission,
                )?;
            }
        }
        let mut states = Vec::new();
        crate::analyzer::structural::admission::reserve_vec(
            &mut states,
            fragment.states.len(),
            self.admission,
        )?;
        states.extend(fragment.states.iter().map(|state| remap[*state]));
        Ok(NfaFragment {
            start: remap[fragment.start],
            end: remap[fragment.end],
            states,
        })
    }
}
