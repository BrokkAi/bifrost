//! Compact completion-reason values shared by resolution answers.
//!
//! Most incomplete answers in a selected operation carry the same source-wide
//! evidence.  A factored value keeps that immutable evidence in one `Arc` and
//! stores only the answer-local additions and sparse removals.

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::ResolutionIncompleteReason;

type Reason = ResolutionIncompleteReason;

// Below this size, storing a layer and its identity index costs more than
// inlining its reasons. Larger layers number at most total input reasons / 33.
const SHARED_LAYER_MIN_BASE: usize = 32;

fn visit_with_poll<T, I, P, F>(values: I, cancelled: &mut P, mut visit: F) -> Option<()>
where
    I: IntoIterator<Item = T>,
    P: FnMut() -> bool + ?Sized,
    F: FnMut(T),
{
    for value in values {
        if cancelled() {
            return None;
        }
        visit(value);
    }
    Some(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    len: usize,
    sum: u64,
    xor: u64,
}

impl Fingerprint {
    fn empty() -> Self {
        Self {
            len: 0,
            sum: 0,
            xor: 0,
        }
    }

    fn include(&mut self, reason: Reason) {
        let value = reason_fingerprint(reason);
        self.len += 1;
        self.sum = self.sum.wrapping_add(value);
        self.xor ^= value;
    }

    fn exclude(&mut self, reason: Reason) {
        let value = reason_fingerprint(reason);
        self.len -= 1;
        self.sum = self.sum.wrapping_sub(value);
        self.xor ^= value;
    }
}

fn reason_fingerprint(reason: Reason) -> u64 {
    let mut hasher = DefaultHasher::new();
    reason.hash(&mut hasher);
    hasher.finish()
}

#[derive(Debug)]
struct CanonicalReasonBase {
    cancelled_index: Option<usize>,
    reasons: Box<[Reason]>,
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone)]
enum CompletionReasonsRepr {
    Factored {
        base: Arc<CanonicalReasonBase>,
        excluded: Box<[usize]>,
        additions: Box<[Reason]>,
    },
}

/// Canonical completion reasons with shared evidence and answer-local deltas.
#[derive(Clone)]
pub struct CompletionReasons(CompletionReasonsRepr);

impl std::fmt::Debug for CompletionReasons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CompletionReasons")
            .field(&self.iter().collect::<Vec<_>>())
            .finish()
    }
}

/// Mutable operation-local union over shared completion bases.
/// Cancelled mutations must be discarded.
///
/// Published views exclude at most half their base because dense exclusions
/// are compacted. A new layer is thus at most twice the effective reasons a
/// by-value union would visit. Folding is paid for by the pinned base lengths
/// added since the last fold, bounding total work by a constant factor of
/// by-value accumulation plus deltas on retained layers, and retained memory
/// by the largest base and additions.
#[derive(Debug, Clone)]
struct ReasonLayer {
    base: Arc<CanonicalReasonBase>,
    excluded: BTreeSet<usize>,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct CompletionReasonUnion {
    layers: Vec<ReasonLayer>,
    indices: HashMap<usize, usize>,
    largest: usize,
    pinned: usize,
    additions: BTreeSet<Reason>,
    cancelled_present: bool,
}

impl std::fmt::Debug for CompletionReasonUnion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CompletionReasonUnion")
            .field(&self.iter().collect::<Vec<_>>())
            .finish()
    }
}

impl CompletionReasonUnion {
    #[doc(hidden)]
    pub fn iter(&self) -> impl Iterator<Item = &Reason> {
        let mut values = BTreeSet::new();
        for layer in &self.layers {
            values.extend(
                layer
                    .base
                    .reasons
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !layer.excluded.contains(index))
                    .map(|(_, reason)| reason),
            );
        }
        values.extend(self.additions.iter());
        values.into_iter()
    }

    #[doc(hidden)]
    pub fn from_shared_with_poll<P>(shared: &CompletionReasons, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        let mut result = Self {
            layers: Vec::new(),
            indices: HashMap::new(),
            largest: 0,
            pinned: 0,
            additions: BTreeSet::new(),
            cancelled_present: false,
        };
        result.include_with_poll(shared, cancelled)?;
        Some(result)
    }

    #[doc(hidden)]
    pub fn include_with_poll<P>(
        &mut self,
        incoming: &CompletionReasons,
        cancelled: &mut P,
    ) -> Option<()>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        let CompletionReasonsRepr::Factored {
            base,
            excluded,
            additions,
        } = &incoming.0;
        // Cancellation is queried after every ledger inclusion. Its position
        // is recorded when the base is built, so shared views stay sparse.
        self.cancelled_present |= base
            .cancelled_index
            .is_some_and(|i| excluded.binary_search(&i).is_err());
        let key = Arc::as_ptr(base) as usize;
        if let Some(&index) = self.indices.get(&key) {
            let layer = &mut self.layers[index];
            let mut intersection = BTreeSet::new();
            if layer.excluded.len() <= excluded.len() {
                for &position in &layer.excluded {
                    if cancelled() {
                        return None;
                    }
                    if excluded.binary_search(&position).is_ok() {
                        intersection.insert(position);
                    }
                }
            } else {
                for &position in excluded.iter() {
                    if cancelled() {
                        return None;
                    }
                    if layer.excluded.contains(&position) {
                        intersection.insert(position);
                    }
                }
            }
            layer.excluded = intersection;
        } else if !self.layers.is_empty() && base.reasons.len() <= SHARED_LAYER_MIN_BASE {
            for (index, &reason) in base.reasons.iter().enumerate() {
                if cancelled() {
                    return None;
                }
                if excluded.binary_search(&index).is_err() {
                    self.additions.insert(reason);
                }
            }
        } else {
            let mut retained = BTreeSet::new();
            for &position in excluded.iter() {
                if cancelled() {
                    return None;
                }
                assert!(position < base.reasons.len());
                retained.insert(position);
            }
            if !self.layers.is_empty()
                && base.reasons.len() > self.layers[self.largest].base.reasons.len()
            {
                self.pinned += self.layers[self.largest].base.reasons.len();
                self.largest = self.layers.len();
            } else if !self.layers.is_empty() {
                self.pinned += base.reasons.len();
            }
            self.indices.insert(key, self.layers.len());
            self.layers.push(ReasonLayer {
                base: base.clone(),
                excluded: retained,
            });
        }
        if self.pinned
            > self.layers[self.largest]
                .base
                .reasons
                .len()
                .saturating_mul(2)
        {
            self.fold_layers_with_poll(cancelled)?;
        }
        for &reason in additions.iter() {
            if cancelled() {
                return None;
            }
            self.cancelled_present |= reason == Reason::Cancelled;
            self.additions.insert(reason);
        }
        Some(())
    }

    #[doc(hidden)]
    pub fn include_reason_with_poll<P>(&mut self, reason: Reason, cancelled: &mut P) -> Option<()>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        self.cancelled_present |= reason == Reason::Cancelled;
        // Probe only the largest shared base. Publication deduplicates reasons
        // that are already present in another layer.
        let layer = &mut self.layers[self.largest];
        if let Ok(index) = binary_search_with_poll(&layer.base.reasons, &reason, cancelled)? {
            layer.excluded.remove(&index);
            return Some(());
        }
        self.additions.insert(reason);
        Some(())
    }

    fn fold_into_with_poll<P>(
        published: &mut ReasonLayer,
        layers: Vec<ReasonLayer>,
        additions: &mut BTreeSet<Reason>,
        cancelled: &mut P,
    ) -> Option<()>
    where
        P: FnMut() -> bool + ?Sized,
    {
        for layer in layers {
            let use_search =
                layer.base.reasons.len().saturating_mul(16) < published.base.reasons.len();
            let mut position = 0;
            for (index, &reason) in layer.base.reasons.iter().enumerate() {
                if cancelled() {
                    return None;
                }
                if layer.excluded.contains(&index) {
                    continue;
                }
                if use_search {
                    match binary_search_with_poll(&published.base.reasons, &reason, cancelled)? {
                        Ok(index) => {
                            published.excluded.remove(&index);
                        }
                        Err(_) => {
                            additions.insert(reason);
                        }
                    }
                } else {
                    while position < published.base.reasons.len()
                        && published.base.reasons[position] < reason
                    {
                        if cancelled() {
                            return None;
                        }
                        position += 1;
                    }
                    if published.base.reasons.get(position) == Some(&reason) {
                        published.excluded.remove(&position);
                    } else {
                        additions.insert(reason);
                    }
                }
            }
        }
        Some(())
    }

    fn fold_layers_with_poll<P>(&mut self, cancelled: &mut P) -> Option<()>
    where
        P: FnMut() -> bool + ?Sized,
    {
        let mut published = self.layers.swap_remove(self.largest);
        let layers = std::mem::take(&mut self.layers);
        for layer in &layers {
            if cancelled() {
                return None;
            }
            self.indices.remove(&(Arc::as_ptr(&layer.base) as usize));
        }
        Self::fold_into_with_poll(&mut published, layers, &mut self.additions, cancelled)?;
        self.indices
            .insert(Arc::as_ptr(&published.base) as usize, 0);
        self.layers.push(published);
        self.largest = 0;
        self.pinned = 0;
        Some(())
    }

    #[doc(hidden)]
    pub fn finish_with_poll<P>(mut self, cancelled: &mut P) -> Option<CompletionReasons>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        let mut published = self.layers.swap_remove(self.largest);
        Self::fold_into_with_poll(&mut published, self.layers, &mut self.additions, cancelled)?;
        let mut additions = Vec::new();
        for reason in self.additions {
            if cancelled() {
                return None;
            }
            match binary_search_with_poll(&published.base.reasons, &reason, cancelled)? {
                Ok(position) => {
                    published.excluded.remove(&position);
                }
                Err(_) => additions.push(reason),
            }
        }
        let mut excluded = Vec::with_capacity(published.excluded.len());
        for index in published.excluded {
            if cancelled() {
                return None;
            }
            excluded.push(index);
        }
        Some(
            CompletionReasons::from_validated_base_parts_with_poll(
                published.base,
                excluded.into_boxed_slice(),
                additions.into_boxed_slice(),
                cancelled,
            )?
            .expect("a union of nonempty shared evidence remains nonempty"),
        )
    }

    #[doc(hidden)]
    pub fn contains_with_poll<P>(&self, reason: &Reason, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        if *reason == Reason::Cancelled {
            return Some(self.cancelled_present);
        }
        if self.additions.contains(reason) {
            return Some(true);
        }
        for layer in &self.layers {
            if let Ok(index) = binary_search_with_poll(&layer.base.reasons, reason, cancelled)?
                && !layer.excluded.contains(&index)
            {
                return Some(true);
            }
        }
        Some(false)
    }

    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        let mut result = Self {
            layers: Vec::new(),
            indices: HashMap::new(),
            largest: self.largest,
            pinned: self.pinned,
            additions: BTreeSet::new(),
            cancelled_present: self.cancelled_present,
        };
        for layer in &self.layers {
            if cancelled() {
                return None;
            }
            let mut excluded = BTreeSet::new();
            visit_with_poll(layer.excluded.iter().copied(), cancelled, |i| {
                excluded.insert(i);
            })?;
            result
                .indices
                .insert(Arc::as_ptr(&layer.base) as usize, result.layers.len());
            result.layers.push(ReasonLayer {
                base: layer.base.clone(),
                excluded,
            });
        }
        visit_with_poll(self.additions.iter().copied(), cancelled, |r| {
            result.additions.insert(r);
        })?;
        Some(result)
    }
}

impl From<Box<[ResolutionIncompleteReason]>> for CompletionReasons {
    fn from(reasons: Box<[ResolutionIncompleteReason]>) -> Self {
        let mut reasons = reasons.into_vec();
        reasons.sort_unstable();
        reasons.dedup();
        Self::from_canonical_box(reasons.into_boxed_slice())
    }
}

impl From<Vec<ResolutionIncompleteReason>> for CompletionReasons {
    fn from(reasons: Vec<ResolutionIncompleteReason>) -> Self {
        Self::from(reasons.into_boxed_slice())
    }
}

impl CompletionReasons {
    /// Canonicalize an entire reason bucket once, preserving the union order.
    #[doc(hidden)]
    pub fn from_reasons(reasons: impl IntoIterator<Item = Reason>) -> Self {
        Self::from_iter_with_poll(reasons, &mut || false)
            .expect("the non-cancellable completion union cannot be cancelled")
    }

    fn from_iter_with_poll<P>(
        reasons: impl IntoIterator<Item = Reason>,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        let reasons = canonical_reasons_with_seed_and_poll(BTreeSet::new(), reasons, cancelled)?;
        assert!(
            !reasons.is_empty(),
            "incomplete resolution requires a reason"
        );
        Self::from_canonical_box_with_poll(reasons, cancelled)
    }

    /// Construct a shared base from strictly sorted, deduplicated reasons.
    /// Positions used by `shared_without_positions` index this box.
    #[doc(hidden)]
    pub fn from_canonical_box(reasons: Box<[Reason]>) -> Self {
        Self::from_canonical_box_with_poll(reasons, &mut || false)
            .expect("the non-cancellable completion base cannot be cancelled")
    }

    /// [`Self::from_canonical_box`] that polls once per reason while it
    /// fingerprints the new base, so a cancellable caller observes
    /// cancellation throughout this linear pass.
    #[doc(hidden)]
    pub fn from_canonical_box_with_poll<P>(
        reasons: Box<[Reason]>,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        assert!(
            !reasons.is_empty(),
            "incomplete resolution requires a reason"
        );
        let mut base_fingerprint = Fingerprint::empty();
        let mut cancelled_index = None;
        for (index, &reason) in reasons.iter().enumerate() {
            if cancelled() {
                return None;
            }
            // Validate strict order inside the polled pass.
            debug_assert!(index == 0 || reasons[index - 1] < reason);
            base_fingerprint.include(reason);
            if reason == Reason::Cancelled {
                cancelled_index = Some(index);
            }
        }
        Some(Self(CompletionReasonsRepr::Factored {
            base: Arc::new(CanonicalReasonBase {
                fingerprint: base_fingerprint,
                cancelled_index,
                reasons,
            }),
            excluded: Box::new([]),
            additions: Box::new([]),
        }))
    }

    /// The same shared base with a sparse set of its positions removed.
    ///
    /// `excluded` names positions of the base in strictly increasing order.
    /// `None` says every reason was removed, which is a complete answer. The
    /// result keeps the base for sparse exclusions; dense exclusions publish
    /// a compact base instead.
    ///
    /// This is for a reader that publishes one base and then hands out
    /// filtered views of it, so the value it is called on carries the whole
    /// base and no deltas of its own.
    #[doc(hidden)]
    pub fn shared_without_positions(&self, excluded: Box<[usize]>) -> Option<Self> {
        let CompletionReasonsRepr::Factored {
            base,
            excluded: base_excluded,
            additions,
        } = &self.0;
        assert!(
            base_excluded.is_empty() && additions.is_empty(),
            "a filtered view requires the whole shared base, not a delta of it"
        );
        Self::from_validated_base_parts(base.clone(), excluded, Box::new([]))
    }

    fn from_validated_base_parts(
        base: Arc<CanonicalReasonBase>,
        excluded: Box<[usize]>,
        additions: Box<[Reason]>,
    ) -> Option<Self> {
        Self::from_validated_base_parts_with_poll(base, excluded, additions, &mut || false)
            .expect("non-cancellable publication cannot be cancelled")
    }

    fn from_validated_base_parts_with_poll<P>(
        base: Arc<CanonicalReasonBase>,
        excluded: Box<[usize]>,
        additions: Box<[Reason]>,
        cancelled: &mut P,
    ) -> Option<Option<Self>>
    where
        P: FnMut() -> bool + ?Sized,
    {
        debug_assert!(
            excluded.windows(2).all(|pair| pair[0] < pair[1])
                && excluded.iter().all(|&index| index < base.reasons.len())
                && additions.windows(2).all(|pair| pair[0] < pair[1])
                && additions
                    .iter()
                    .all(|reason| base.reasons.binary_search(reason).is_err())
        );
        if base.reasons.len() == excluded.len() && additions.is_empty() {
            return Some(None);
        }
        if excluded.len() > base.reasons.len() / 2 {
            let mut survivors = Vec::with_capacity(base.reasons.len() - excluded.len());
            let mut exclusions = excluded.iter().copied().peekable();
            for (index, &reason) in base.reasons.iter().enumerate() {
                if cancelled() {
                    return None;
                }
                if exclusions.peek() == Some(&index) {
                    exclusions.next();
                } else {
                    survivors.push(reason);
                }
            }
            let mut merged = Vec::with_capacity(survivors.len() + additions.len());
            let mut left = survivors.into_iter().peekable();
            let mut right = additions.iter().copied().peekable();
            let mut fingerprint = Fingerprint::empty();
            let mut cancelled_index = None;
            while left.peek().is_some() || right.peek().is_some() {
                if cancelled() {
                    return None;
                }
                let reason = match (left.peek(), right.peek()) {
                    (Some(a), Some(b)) if a < b => left.next().unwrap(),
                    (Some(_), None) => left.next().unwrap(),
                    _ => right.next().unwrap(),
                };
                fingerprint.include(reason);
                if reason == Reason::Cancelled {
                    cancelled_index = Some(merged.len());
                }
                merged.push(reason);
            }
            return Some(Some(Self(CompletionReasonsRepr::Factored {
                base: Arc::new(CanonicalReasonBase {
                    reasons: merged.into_boxed_slice(),
                    fingerprint,
                    cancelled_index,
                }),
                excluded: Box::new([]),
                additions: Box::new([]),
            })));
        }
        Some(Some(Self(CompletionReasonsRepr::Factored {
            base,
            excluded,
            additions,
        })))
    }

    /// Number of represented copy units in the cooperative clone path.
    #[doc(hidden)]
    pub fn clone_work_len(&self) -> usize {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                excluded,
                additions,
                ..
            } => 1 + excluded.len() + additions.len(),
        }
    }

    /// Return the commutative hash payload without materializing shared base
    /// evidence, polling once for the shared handle and once per sparse delta.
    #[doc(hidden)]
    pub fn fingerprint_with_poll<P>(&self, cancelled: &mut P) -> Option<(usize, u64, u64)>
    where
        P: FnMut() -> bool + ?Sized,
    {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                if cancelled() {
                    return None;
                }
                let mut fingerprint = base.fingerprint;
                for &index in excluded.iter() {
                    if cancelled() {
                        return None;
                    }
                    fingerprint.exclude(base.reasons[index]);
                }
                for &reason in additions.iter() {
                    if cancelled() {
                        return None;
                    }
                    fingerprint.include(reason);
                }
                Some((fingerprint.len, fingerprint.sum, fingerprint.xor))
            }
        }
    }

    pub fn iter(&self) -> CompletionReasonIter<'_> {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => CompletionReasonIter {
                repr: CompletionReasonIterRepr::Factored {
                    base: &base.reasons,
                    excluded,
                    additions,
                    base_position: 0,
                    excluded_position: 0,
                    additions_position: 0,
                },
            },
        }
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => base.reasons.len() - excluded.len() + additions.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<&ResolutionIncompleteReason> {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } if excluded.is_empty() && additions.is_empty() => base.reasons.get(index),
            _ => self.iter().nth(index),
        }
    }

    pub fn contains(&self, reason: &ResolutionIncompleteReason) -> bool {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => match base.reasons.binary_search(reason) {
                Ok(index) => excluded.binary_search(&index).is_err(),
                Err(_) => additions.binary_search(reason).is_ok(),
            },
        }
    }

    pub fn into_vec(self) -> Vec<ResolutionIncompleteReason> {
        match self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                let base = if excluded.is_empty() && additions.is_empty() {
                    match Arc::try_unwrap(base) {
                        Ok(base) => return base.reasons.into_vec(),
                        Err(base) => base,
                    }
                } else {
                    base
                };
                let mut reasons =
                    Vec::with_capacity(base.reasons.len() - excluded.len() + additions.len());
                let iterator = CompletionReasonIter {
                    repr: CompletionReasonIterRepr::Factored {
                        base: &base.reasons,
                        excluded: &excluded,
                        additions: &additions,
                        base_position: 0,
                        excluded_position: 0,
                        additions_position: 0,
                    },
                };
                for reason in iterator {
                    reasons.push(*reason);
                }
                reasons
            }
        }
    }

    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                if cancelled() {
                    return None;
                }
                let excluded = copy_slice_with_poll(excluded, cancelled)?;
                let additions = copy_slice_with_poll(additions, cancelled)?;
                Some(
                    Self::from_validated_base_parts_with_poll(
                        base.clone(),
                        excluded,
                        additions,
                        cancelled,
                    )?
                    .expect("cloning a nonempty factored completion preserves evidence"),
                )
            }
        }
    }

    #[doc(hidden)]
    pub fn contains_with_poll<P>(&self, reason: &Reason, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool + ?Sized,
    {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                if cancelled() {
                    return None;
                }
                match binary_search_with_poll(&base.reasons, reason, cancelled)? {
                    Ok(index) => {
                        Some(binary_search_with_poll(excluded, &index, cancelled)?.is_err())
                    }
                    Err(_) => Some(binary_search_with_poll(additions, reason, cancelled)?.is_ok()),
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn union_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        match (&self.0, &other.0) {
            (
                CompletionReasonsRepr::Factored {
                    base: left_base,
                    excluded: left_excluded,
                    additions: left_additions,
                },
                CompletionReasonsRepr::Factored {
                    base: right_base,
                    excluded: right_excluded,
                    additions: right_additions,
                },
            ) if Arc::ptr_eq(left_base, right_base) => {
                if cancelled() {
                    return None;
                }
                let mut excluded =
                    Vec::with_capacity(left_excluded.len().min(right_excluded.len()));
                let mut left_position = 0;
                let mut right_position = 0;
                while left_position < left_excluded.len() && right_position < right_excluded.len() {
                    if cancelled() {
                        return None;
                    }
                    match left_excluded[left_position].cmp(&right_excluded[right_position]) {
                        Ordering::Less => left_position += 1,
                        Ordering::Greater => right_position += 1,
                        Ordering::Equal => {
                            excluded.push(left_excluded[left_position]);
                            left_position += 1;
                            right_position += 1;
                        }
                    }
                }
                let additions = canonical_additions_union_with_poll(
                    left_additions.iter().copied(),
                    right_additions.iter().copied(),
                    cancelled,
                )?;
                Some(
                    Self::from_validated_base_parts_with_poll(
                        left_base.clone(),
                        excluded.into_boxed_slice(),
                        additions,
                        cancelled,
                    )?
                    .expect("a union of nonempty factored values is nonempty"),
                )
            }
            (
                CompletionReasonsRepr::Factored { base: left, .. },
                CompletionReasonsRepr::Factored { base: right, .. },
            ) => {
                let (larger, smaller) = if left.reasons.len() >= right.reasons.len() {
                    (self, other)
                } else {
                    (other, self)
                };
                let mut union = CompletionReasonUnion::from_shared_with_poll(larger, cancelled)?;
                for &reason in smaller.iter() {
                    union.include_reason_with_poll(reason, cancelled)?;
                }
                union.finish_with_poll(cancelled)
            }
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut never_cancelled = || false;
        self.union_with_poll(other, &mut never_cancelled)
            .expect("the non-cancellable completion union cannot be cancelled")
    }

    #[doc(hidden)]
    pub fn without_reasons_with_poll<I, P>(
        &self,
        reasons: I,
        cancelled: &mut P,
    ) -> Option<Option<Self>>
    where
        I: IntoIterator<Item = Reason>,
        P: FnMut() -> bool + ?Sized,
    {
        let mut removed = BTreeSet::new();
        for reason in reasons {
            if cancelled() {
                return None;
            }
            removed.insert(reason);
        }
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded: current_excluded,
                additions: current_additions,
            } => {
                if cancelled() {
                    return None;
                }
                let mut new_indices = Vec::new();
                for reason in &removed {
                    if cancelled() {
                        return None;
                    }
                    if let Ok(index) = base.reasons.binary_search(reason) {
                        new_indices.push(index);
                    }
                }
                let mut excluded = Vec::with_capacity(current_excluded.len() + new_indices.len());
                let mut old = current_excluded.iter().copied().peekable();
                let mut new = new_indices.into_iter().peekable();
                while old.peek().is_some() || new.peek().is_some() {
                    if cancelled() {
                        return None;
                    }
                    match (old.peek(), new.peek()) {
                        (Some(a), Some(b)) if a == b => {
                            excluded.push(old.next().unwrap());
                            new.next();
                        }
                        (Some(a), Some(b)) if a < b => excluded.push(old.next().unwrap()),
                        (Some(_), None) => excluded.push(old.next().unwrap()),
                        _ => excluded.push(new.next().unwrap()),
                    }
                }
                let mut additions = Vec::with_capacity(current_additions.len());
                for &reason in current_additions.iter() {
                    if cancelled() {
                        return None;
                    }
                    if !removed.contains(&reason) {
                        additions.push(reason);
                    }
                }
                Self::from_validated_base_parts_with_poll(
                    base.clone(),
                    excluded.into_boxed_slice(),
                    additions.into_boxed_slice(),
                    cancelled,
                )
            }
        }
    }

    pub fn without_reasons(
        &self,
        reasons: impl IntoIterator<Item = ResolutionIncompleteReason>,
    ) -> Option<Self> {
        let mut never_cancelled = || false;
        self.without_reasons_with_poll(reasons, &mut never_cancelled)
            .expect("the non-cancellable completion filter cannot be cancelled")
    }

    #[doc(hidden)]
    pub fn equals_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        match (&self.0, &other.0) {
            (
                CompletionReasonsRepr::Factored {
                    base: left_base,
                    excluded: left_excluded,
                    additions: left_additions,
                },
                CompletionReasonsRepr::Factored {
                    base: right_base,
                    excluded: right_excluded,
                    additions: right_additions,
                },
            ) if Arc::ptr_eq(left_base, right_base) => {
                if left_excluded.len() != right_excluded.len()
                    || left_additions.len() != right_additions.len()
                {
                    return Some(false);
                }
                for (left, right) in left_excluded.iter().zip(right_excluded.iter()) {
                    if cancelled() {
                        return None;
                    }
                    if left != right {
                        return Some(false);
                    }
                }
                for (left, right) in left_additions.iter().zip(right_additions.iter()) {
                    if cancelled() {
                        return None;
                    }
                    if left != right {
                        return Some(false);
                    }
                }
                Some(true)
            }
            _ => {
                if self.len() != other.len() {
                    return Some(false);
                }
                for (left, right) in self.iter().zip(other.iter()) {
                    if cancelled() {
                        return None;
                    }
                    if left != right {
                        return Some(false);
                    }
                }
                Some(true)
            }
        }
    }
}

fn copy_slice_with_poll<T: Copy, P>(values: &[T], mut cancelled: &mut P) -> Option<Box<[T]>>
where
    P: FnMut() -> bool + ?Sized,
{
    super::model::clone_copy_slice_with_poll(values, &mut cancelled).map(Vec::into_boxed_slice)
}

fn binary_search_with_poll<T, P>(
    values: &[T],
    key: &T,
    cancelled: &mut P,
) -> Option<Result<usize, usize>>
where
    T: Ord,
    P: FnMut() -> bool + ?Sized,
{
    let mut lower = 0;
    let mut upper = values.len();
    while lower < upper {
        if cancelled() {
            return None;
        }
        let middle = lower + (upper - lower) / 2;
        match values[middle].cmp(key) {
            Ordering::Less => lower = middle + 1,
            Ordering::Greater => upper = middle,
            Ordering::Equal => return Some(Ok(middle)),
        }
    }
    Some(Err(lower))
}

#[doc(hidden)]
pub fn canonical_reasons_with_seed_and_poll<P>(
    mut canonical: BTreeSet<Reason>,
    incoming: impl IntoIterator<Item = Reason>,
    cancelled: &mut P,
) -> Option<Box<[ResolutionIncompleteReason]>>
where
    P: FnMut() -> bool + ?Sized,
{
    if cancelled() {
        return None;
    }
    for reason in incoming {
        if cancelled() {
            return None;
        }
        canonical.insert(reason);
    }
    let mut reasons = Vec::with_capacity(canonical.len());
    while let Some(reason) = canonical.pop_first() {
        if cancelled() {
            return None;
        }
        reasons.push(reason);
    }
    Some(reasons.into_boxed_slice())
}

fn canonical_additions_union_with_poll<I, J, P>(
    left: I,
    right: J,
    cancelled: &mut P,
) -> Option<Box<[Reason]>>
where
    I: IntoIterator<Item = Reason>,
    J: IntoIterator<Item = Reason>,
    P: FnMut() -> bool + ?Sized,
{
    canonical_reasons_with_seed_and_poll(BTreeSet::new(), left.into_iter().chain(right), cancelled)
}

/// Iterator over the effective ordered reason sequence.
pub struct CompletionReasonIter<'a> {
    repr: CompletionReasonIterRepr<'a>,
}

enum CompletionReasonIterRepr<'a> {
    Factored {
        base: &'a [Reason],
        excluded: &'a [usize],
        additions: &'a [Reason],
        base_position: usize,
        excluded_position: usize,
        additions_position: usize,
    },
}

impl<'a> Iterator for CompletionReasonIter<'a> {
    type Item = &'a ResolutionIncompleteReason;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.repr {
            CompletionReasonIterRepr::Factored {
                base,
                excluded,
                additions,
                base_position,
                excluded_position,
                additions_position,
            } => {
                while *base_position < base.len()
                    && excluded.get(*excluded_position) == Some(&*base_position)
                {
                    *base_position += 1;
                    *excluded_position += 1;
                }
                match (base.get(*base_position), additions.get(*additions_position)) {
                    (Some(base_reason), Some(addition)) if addition < base_reason => {
                        *additions_position += 1;
                        Some(addition)
                    }
                    (Some(base_reason), _) => {
                        *base_position += 1;
                        Some(base_reason)
                    }
                    (None, Some(addition)) => {
                        *additions_position += 1;
                        Some(addition)
                    }
                    (None, None) => None,
                }
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match &self.repr {
            CompletionReasonIterRepr::Factored {
                base,
                excluded,
                additions,
                base_position,
                excluded_position,
                additions_position,
            } => {
                let excluded_remaining = excluded.len() - *excluded_position;
                let base_remaining = base.len() - *base_position;
                base_remaining - excluded_remaining + additions.len() - *additions_position
            }
        };
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for CompletionReasonIter<'_> {}

impl<'a> IntoIterator for &'a CompletionReasons {
    type Item = &'a Reason;
    type IntoIter = CompletionReasonIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for CompletionReasons {
    fn eq(&self, other: &Self) -> bool {
        self.equal_by_shared_base(other)
            .unwrap_or_else(|| self.iter().eq(other.iter()))
    }
}

impl Eq for CompletionReasons {}

impl PartialOrd for CompletionReasons {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CompletionReasons {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.equal_by_shared_base(other) == Some(true) {
            return Ordering::Equal;
        }
        self.iter().cmp(other.iter())
    }
}

impl CompletionReasons {
    #[doc(hidden)]
    pub fn shares_base_with(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (CompletionReasonsRepr::Factored { base: left, .. }, CompletionReasonsRepr::Factored { base: right, .. }) if Arc::ptr_eq(left, right))
    }

    fn equal_by_shared_base(&self, other: &Self) -> Option<bool> {
        match (&self.0, &other.0) {
            (
                CompletionReasonsRepr::Factored {
                    base: left_base,
                    excluded: left_excluded,
                    additions: left_additions,
                },
                CompletionReasonsRepr::Factored {
                    base: right_base,
                    excluded: right_excluded,
                    additions: right_additions,
                },
            ) if Arc::ptr_eq(left_base, right_base) => {
                Some(left_excluded == right_excluded && left_additions == right_additions)
            }
            _ => None,
        }
    }
}

impl Hash for CompletionReasons {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (len, sum, xor) = match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                let mut fingerprint = base.fingerprint;
                for &index in excluded.iter() {
                    fingerprint.exclude(base.reasons[index]);
                }
                for &reason in additions.iter() {
                    fingerprint.include(reason);
                }
                (fingerprint.len, fingerprint.sum, fingerprint.xor)
            }
        };
        state.write_usize(len);
        state.write_u64(sum);
        state.write_u64(xor);
    }
}

impl CompletionReasons {
    #[doc(hidden)]
    pub fn charge_retained(&self, heap: &mut crate::cache_budget::RetainedHeap) {
        match &self.0 {
            CompletionReasonsRepr::Factored {
                base,
                excluded,
                additions,
            } => {
                heap.arc(base, |base, heap| heap.slice(&base.reasons));
                heap.slice(excluded);
                heap.slice(additions);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "incomplete resolution requires a reason")]
    fn empty_reason_set_is_rejected() {
        let _ = CompletionReasons::from(Vec::new());
    }

    fn reason(name: &str) -> Reason {
        Reason::UnsupportedSemantic(super::super::SemanticId::for_test(name.as_bytes()))
    }

    #[cfg(test)]
    #[test]
    fn alternate_bases_compare_and_hash_by_effective_sequence() {
        let a = reason("a");
        let b = reason("b");
        let first = CompletionReasons::from(vec![a, b]);
        let second = CompletionReasons::from(vec![a]);
        let mut never_cancelled = || false;
        let first = first.clone_with_poll(&mut never_cancelled).unwrap();
        let second = second.clone_with_poll(&mut never_cancelled).unwrap();
        let second = second.union(&CompletionReasons::from(vec![b]));
        assert_eq!(first, second);
        let mut canonical = vec![a, b];
        canonical.sort_unstable();
        let raw = CompletionReasons::from(canonical);
        assert_eq!(first, raw);

        let mut left_hasher = DefaultHasher::new();
        first.hash(&mut left_hasher);
        let mut right_hasher = DefaultHasher::new();
        raw.hash(&mut right_hasher);
        assert_eq!(left_hasher.finish(), right_hasher.finish());
        assert_eq!(first.cmp(&second), Ordering::Equal);
        let mut never_cancelled = || false;
        assert_eq!(
            first.fingerprint_with_poll(&mut never_cancelled),
            second.fingerprint_with_poll(&mut never_cancelled)
        );
    }

    #[cfg(test)]
    #[test]
    fn small_factored_algebra_matches_set_oracle() {
        let reasons = [reason("law-a"), reason("law-b"), reason("law-c")];
        for base_mask in 1_u8..8 {
            let base_values = reasons
                .iter()
                .enumerate()
                .filter_map(|(index, &reason)| (base_mask & (1 << index) != 0).then_some(reason))
                .collect::<Vec<_>>();
            let base = CompletionReasons::from(base_values);
            let mut never_cancelled = || false;
            let base = base.clone_with_poll(&mut never_cancelled).unwrap();
            for additions_mask in 0_u8..8 {
                let additions = reasons
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &reason)| {
                        (additions_mask & (1 << index) != 0).then_some(reason)
                    })
                    .collect::<Vec<_>>();
                let factored = if additions.is_empty() {
                    base.clone()
                } else {
                    base.union(&CompletionReasons::from(additions))
                };
                for removed_mask in 0_u8..8 {
                    let mut expected = reasons
                        .iter()
                        .enumerate()
                        .filter_map(|(index, &reason)| {
                            let present =
                                base_mask & (1 << index) != 0 || additions_mask & (1 << index) != 0;
                            let removed = removed_mask & (1 << index) != 0;
                            (present && !removed).then_some(reason)
                        })
                        .collect::<Vec<_>>();
                    expected.sort_unstable();
                    let actual = factored.without_reasons(reasons.iter().enumerate().filter_map(
                        |(index, &reason)| (removed_mask & (1 << index) != 0).then_some(reason),
                    ));
                    if expected.is_empty() {
                        assert_eq!(actual, None);
                    } else {
                        assert_eq!(actual.unwrap().into_vec(), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn union_cancellation_membership_tracks_sparse_views_and_direct_reasons() {
        let cancelled = Reason::Cancelled;
        let other = reason("cancellation-cache-other");
        let base = CompletionReasons::from(vec![cancelled, other]);
        let without = base.without_reasons([cancelled]).unwrap();
        let mut union =
            CompletionReasonUnion::from_shared_with_poll(&without, &mut || false).unwrap();
        assert!(!union.contains_with_poll(&cancelled, &mut || false).unwrap());
        union.include_with_poll(&base, &mut || false).unwrap();
        assert!(union.contains_with_poll(&cancelled, &mut || false).unwrap());
        let clone = union.clone_with_poll(&mut || false).unwrap();
        assert!(clone.contains_with_poll(&cancelled, &mut || false).unwrap());
        let mut direct =
            CompletionReasonUnion::from_shared_with_poll(&without, &mut || false).unwrap();
        direct
            .include_reason_with_poll(cancelled, &mut || false)
            .unwrap();
        assert!(
            direct
                .contains_with_poll(&cancelled, &mut || false)
                .unwrap()
        );
        assert!(
            direct
                .finish_with_poll(&mut || false)
                .unwrap()
                .contains(&cancelled)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#8380: duplicate local bases grew one layer per request")]
    fn duplicate_local_bases_are_accumulated_by_value() {
        let values = [reason("local-a"), reason("local-b"), reason("local-c")];
        let first = CompletionReasons::from(vec![values[0]]);
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut union = CompletionReasonUnion::from_shared_with_poll(&first, &mut poll).unwrap();
        for index in 0..2000 {
            let local = CompletionReasons::from(vec![values[index % values.len()]]);
            union.include_with_poll(&local, &mut poll).unwrap();
        }
        assert_eq!(union.layers.len(), 1);
        let result = union.finish_with_poll(&mut poll).unwrap();
        assert_eq!(
            result.iter().copied().collect::<BTreeSet<_>>(),
            values.into_iter().collect()
        );
        assert!(polls < 2000 * 10, "{polls} polls");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8380: repeated equal inventories pinned one base per request"
    )]
    fn duplicate_large_bases_fold_amortized() {
        const N: usize = 200;
        const M: usize = 100;
        let values: Vec<_> = (0..M).map(|i| reason(&format!("fold-{i}"))).collect();
        let first = CompletionReasons::from(values.clone());
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut union = CompletionReasonUnion::from_shared_with_poll(&first, &mut poll).unwrap();
        for _ in 0..N {
            let incoming = CompletionReasons::from(values.clone());
            union.include_with_poll(&incoming, &mut poll).unwrap();
            assert!(union.layers.len() <= 3);
        }
        let result = union.finish_with_poll(&mut poll).unwrap();
        assert_eq!(
            result.iter().copied().collect::<BTreeSet<_>>(),
            values.into_iter().collect()
        );
        assert!(polls < 10 * N * M, "{polls} polls");
    }

    #[test]
    fn folding_layers_preserves_exclusions_and_cancellation() {
        let values: Vec<_> = (0..150)
            .map(|i| reason(&format!("fold-mixed-{i}")))
            .collect();
        let mut operands = Vec::new();
        for offset in [0, 10, 20, 30] {
            let mut base = values[offset..offset + 100].to_vec();
            base.push(Reason::Cancelled);
            let full = CompletionReasons::from(base);
            operands.push(
                full.without_reasons([values[offset], Reason::Cancelled])
                    .unwrap(),
            );
        }
        let mut union =
            CompletionReasonUnion::from_shared_with_poll(&operands[0], &mut || false).unwrap();
        for operand in &operands[1..] {
            union.include_with_poll(operand, &mut || false).unwrap();
        }
        assert!(
            !union
                .contains_with_poll(&Reason::Cancelled, &mut || false)
                .unwrap()
        );
        let mut clone = union.clone_with_poll(&mut || false).unwrap();
        clone
            .include_reason_with_poll(Reason::Cancelled, &mut || false)
            .unwrap();
        assert!(
            clone
                .contains_with_poll(&Reason::Cancelled, &mut || false)
                .unwrap()
        );
        let expected: BTreeSet<_> = operands
            .iter()
            .flat_map(|value| value.iter().copied())
            .collect();
        let result = union.finish_with_poll(&mut || false).unwrap();
        assert_eq!(result.iter().copied().collect::<BTreeSet<_>>(), expected);
        assert!(
            clone
                .finish_with_poll(&mut || false)
                .unwrap()
                .contains(&Reason::Cancelled)
        );
    }

    #[test]
    fn distinct_singleton_union_has_linear_poll_cost() {
        const N: usize = 1024;
        let values: Vec<_> = (0..N)
            .map(|i| CompletionReasons::from(vec![reason(&format!("singleton-{i}"))]))
            .collect();
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut union =
            CompletionReasonUnion::from_shared_with_poll(&values[0], &mut poll).unwrap();
        for value in &values[1..] {
            union.include_with_poll(value, &mut poll).unwrap();
        }
        let result = union.finish_with_poll(&mut poll).unwrap();
        assert_eq!(result.len(), N);
        assert!(polls <= 10 * N, "{polls} polls for {N} atoms");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8380: dense exclusions made repeated filters scan the original inventory"
    )]
    fn dense_filters_compact_but_sparse_views_share() {
        const M: usize = 4096;
        let values: Vec<_> = (0..M).map(|i| reason(&format!("dense-{i}"))).collect();
        let base = CompletionReasons::from(values.clone());
        let sparse = base.without_reasons([values[0]]).unwrap();
        let CompletionReasonsRepr::Factored { base: original, .. } = &base.0;
        let CompletionReasonsRepr::Factored {
            base: sparse_base, ..
        } = &sparse.0;
        assert!(Arc::ptr_eq(original, sparse_base));
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut current = base
            .without_reasons_with_poll(values[64..].iter().copied(), &mut poll)
            .unwrap()
            .unwrap();
        for &value in &values[1..61] {
            current = current
                .without_reasons_with_poll([value], &mut poll)
                .unwrap()
                .unwrap();
        }
        let expected = CompletionReasons::from(vec![values[0], values[61], values[62], values[63]]);
        assert!(current.equals_with_poll(&expected, &mut poll).unwrap());
        let joined = current.union_with_poll(&expected, &mut poll).unwrap();
        let mut builder = CompletionReasonUnion::from_shared_with_poll(&joined, &mut poll).unwrap();
        builder.include_with_poll(&expected, &mut poll).unwrap();
        assert_eq!(builder.finish_with_poll(&mut poll).unwrap(), expected);
        assert!(polls < 12 * M, "{polls} polls for {M} reasons");
    }

    #[test]
    fn repeated_large_exclusions_have_linear_poll_cost() {
        const M: usize = 4096;
        let values: Vec<_> = (0..M).map(|i| reason(&format!("inventory-{i}"))).collect();
        let base = CompletionReasons::from(values.clone());
        let first = base
            .without_reasons(values[M / 2..].iter().copied())
            .unwrap();
        let mut polls = 0;
        let result = first
            .without_reasons_with_poll(values[1..M / 2].iter().copied(), &mut || {
                polls += 1;
                false
            })
            .unwrap()
            .unwrap();
        assert_eq!(result.len(), 1);
        assert!(result.contains(&values[0]));
        assert!(polls <= 3 * M, "{polls} polls for {M} reasons");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8380: alternating shared bases repeatedly scanned the old base"
    )]
    fn alternating_bases_have_linear_poll_cost() {
        const N: usize = 2000;
        const K: usize = 200;
        let values: Vec<_> = (0..N).map(|i| reason(&format!("layer-{i}"))).collect();
        let a = CompletionReasons::from(values.clone());
        let mut larger = values.clone();
        larger.push(reason("layer-extra"));
        let b = CompletionReasons::from(larger.clone());
        let _shared_b = b.clone();
        let views: Vec<_> = values[..K]
            .iter()
            .map(|&r| a.without_reasons([r]).unwrap())
            .collect();
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut union = CompletionReasonUnion::from_shared_with_poll(&views[0], &mut poll).unwrap();
        union.include_with_poll(&b, &mut poll).unwrap();
        for view in &views {
            union.include_with_poll(view, &mut poll).unwrap();
        }
        let result = union.finish_with_poll(&mut poll).unwrap();
        assert_eq!(
            result.iter().copied().collect::<BTreeSet<_>>(),
            larger.into_iter().collect()
        );
        assert!(polls < 4 * N + 50 * K, "{polls} polls");
    }

    #[test]
    fn different_base_union_retains_inventory_with_sparse_poll_cost() {
        const M: usize = 1024;
        const K: usize = 128;
        let inventory = CompletionReasons::from(
            (0..M)
                .map(|i| reason(&format!("inventory-{i}")))
                .collect::<Vec<_>>(),
        );
        let CompletionReasonsRepr::Factored { base, .. } = &inventory.0;
        for reverse in [false, true] {
            let mut polls = 0;
            for i in 0..K {
                let single = CompletionReasons::from(vec![reason(&format!("fresh-{i}"))]);
                let (left, right) = if reverse {
                    (&single, &inventory)
                } else {
                    (&inventory, &single)
                };
                let result = left
                    .union_with_poll(right, &mut || {
                        polls += 1;
                        false
                    })
                    .unwrap();
                let CompletionReasonsRepr::Factored {
                    base: result_base, ..
                } = &result.0;
                assert!(Arc::ptr_eq(base, result_base));
                assert_eq!(result.len(), M + 1);
            }
            assert!(
                polls <= M + 20 * K,
                "{polls} polls for {K} unions with {M} reasons"
            );
        }
    }

    #[test]
    fn local_reason_then_shared_views_has_sparse_poll_cost() {
        const M: usize = 1024;
        const K: usize = 128;
        let inventory: Vec<_> = (0..M).map(|i| reason(&format!("inventory-{i}"))).collect();
        let base = CompletionReasons::from(inventory.clone());
        let views: Vec<_> = (0..K)
            .map(|i| base.without_reasons([inventory[i]]).unwrap())
            .collect();
        let local = reason("local-only");
        let initial = CompletionReasons::from(vec![local]);
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            false
        };
        let mut union = CompletionReasonUnion::from_shared_with_poll(&initial, &mut poll).unwrap();
        for view in &views {
            union.include_with_poll(view, &mut poll).unwrap();
        }
        let result = union.finish_with_poll(&mut poll).unwrap();
        assert_eq!(result.len(), M + 1);
        assert!(result.contains(&local));
        assert!(
            polls <= M + 10 * K,
            "{polls} polls for {K} views of {M} reasons"
        );
    }

    #[cfg(test)]
    #[test]
    fn mutable_union_exhaustive_small_set_laws() {
        let reasons = [
            reason("exhaustive-a"),
            reason("exhaustive-b"),
            reason("exhaustive-c"),
        ];
        let shared = CompletionReasons::from(reasons.to_vec())
            .clone_with_poll(&mut || false)
            .unwrap();
        for left_removed in 0_u8..8 {
            let left =
                shared.without_reasons(reasons.iter().enumerate().filter_map(|(index, &value)| {
                    (left_removed & (1 << index) != 0).then_some(value)
                }));
            let Some(left) = left else { continue };
            for right_removed in 0_u8..8 {
                let right = shared.without_reasons(reasons.iter().enumerate().filter_map(
                    |(index, &value)| (right_removed & (1 << index) != 0).then_some(value),
                ));
                let Some(right) = right else { continue };
                let mut union =
                    CompletionReasonUnion::from_shared_with_poll(&left, &mut || false).unwrap();
                union.include_with_poll(&right, &mut || false).unwrap();
                let expected = reasons
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &value)| {
                        ((left_removed & (1 << index) == 0) || (right_removed & (1 << index) == 0))
                            .then_some(value)
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    union
                        .finish_with_poll(&mut || false)
                        .unwrap()
                        .iter()
                        .copied()
                        .collect::<BTreeSet<_>>(),
                    expected
                );
            }
        }

        for left_mask in 1_u8..8 {
            let left_values = reasons
                .iter()
                .enumerate()
                .filter_map(|(index, &value)| (left_mask & (1 << index) != 0).then_some(value))
                .collect::<Vec<_>>();
            let left = CompletionReasons::from(left_values)
                .clone_with_poll(&mut || false)
                .unwrap();
            for right_mask in 1_u8..8 {
                let right_values = reasons
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &value)| (right_mask & (1 << index) != 0).then_some(value))
                    .collect::<Vec<_>>();
                let right = CompletionReasons::from(right_values)
                    .clone_with_poll(&mut || false)
                    .unwrap();
                let mut union =
                    CompletionReasonUnion::from_shared_with_poll(&left, &mut || false).unwrap();
                union.include_with_poll(&right, &mut || false).unwrap();
                let expected = reasons
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &value)| {
                        (left_mask & (1 << index) != 0 || right_mask & (1 << index) != 0)
                            .then_some(value)
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(
                    union
                        .finish_with_poll(&mut || false)
                        .unwrap()
                        .iter()
                        .copied()
                        .collect::<BTreeSet<_>>(),
                    expected
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn mutable_union_contains_and_cancellation_are_transactional() {
        let a = reason("transaction-a");
        let b = reason("transaction-b");
        let c = reason("transaction-c");
        let shared = CompletionReasons::from(vec![a, b])
            .clone_with_poll(&mut || false)
            .unwrap();
        let mut builder =
            CompletionReasonUnion::from_shared_with_poll(&shared, &mut || false).unwrap();
        assert!(builder.contains_with_poll(&a, &mut || false).unwrap());
        assert!(!builder.contains_with_poll(&c, &mut || false).unwrap());
        assert!(builder.contains_with_poll(&a, &mut || true).is_none());

        let incoming = shared
            .without_reasons([b])
            .unwrap()
            .union(&CompletionReasons::from(vec![c]));
        let mut polls = 0;
        assert!(
            builder
                .include_with_poll(&incoming, &mut || {
                    polls += 1;
                    polls >= 2
                })
                .is_none()
        );
        drop(builder);

        let mut retry =
            CompletionReasonUnion::from_shared_with_poll(&shared, &mut || false).unwrap();
        retry.include_with_poll(&incoming, &mut || false).unwrap();
        let retried = retry.finish_with_poll(&mut || false).unwrap();
        assert_eq!(
            retried.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([a, b, c])
        );

        let staged = CompletionReasonUnion::from_shared_with_poll(&shared, &mut || false).unwrap();
        assert!(staged.clone_with_poll(&mut || true).is_none());
        assert!(staged.finish_with_poll(&mut || true).is_none());
        assert!(CompletionReasonUnion::from_shared_with_poll(&shared, &mut || true).is_none());
    }

    #[cfg(test)]
    #[test]
    fn shared_union_intersects_exclusions_and_matches_materialized_value_laws() {
        let universe = [
            reason("base-a"),
            reason("base-b"),
            reason("base-c"),
            reason("extra"),
        ];
        let shared = CompletionReasons::from(universe[..3].to_vec())
            .clone_with_poll(&mut || false)
            .unwrap();
        let mut values = Vec::new();
        for excluded in 0_u8..8 {
            for extra in [false, true] {
                let with_extra = if extra {
                    shared.union(&CompletionReasons::from(vec![universe[3]]))
                } else {
                    shared.clone()
                };
                let filtered =
                    with_extra.without_reasons(universe[..3].iter().enumerate().filter_map(
                        |(index, &reason)| (excluded & (1 << index) != 0).then_some(reason),
                    ));
                let Some(value) = filtered else { continue };
                let expected = universe
                    .iter()
                    .enumerate()
                    .filter_map(|(index, &reason)| {
                        ((index < 3 && excluded & (1 << index) == 0) || (index == 3 && extra))
                            .then_some(reason)
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(value.iter().copied().collect::<BTreeSet<_>>(), expected);
                values.push((value, expected));
            }
        }
        for (left, left_set) in &values {
            for (right, right_set) in &values {
                let combined = left.union(right);
                let expected =
                    CompletionReasons::from(left_set.union(right_set).copied().collect::<Vec<_>>());
                let alternate_base = expected.clone_with_poll(&mut || false).unwrap();
                for equivalent in [&expected, &alternate_base] {
                    assert_eq!(&combined, equivalent);
                    assert_eq!(combined.cmp(equivalent), Ordering::Equal);
                    let mut actual_hash = DefaultHasher::new();
                    let mut expected_hash = DefaultHasher::new();
                    combined.hash(&mut actual_hash);
                    equivalent.hash(&mut expected_hash);
                    assert_eq!(actual_hash.finish(), expected_hash.finish());
                }
            }
        }
    }
    #[cfg(test)]
    #[test]
    fn empty_shared_deltas_still_observe_cancellation() {
        let shared = CompletionReasons::from(vec![reason("base")])
            .clone_with_poll(&mut || false)
            .unwrap();
        assert!(shared.clone_with_poll(&mut || true).is_none());
        assert!(shared.union_with_poll(&shared, &mut || true).is_none());
        assert!(shared.without_reasons_with_poll([], &mut || true).is_none());
        assert!(shared.equals_with_poll(&shared, &mut || true).is_none());
        assert!(shared.fingerprint_with_poll(&mut || true).is_none());
        let mut first_poll = true;
        assert!(
            shared
                .contains_with_poll(&reason("base"), &mut || { std::mem::take(&mut first_poll) })
                .is_none()
        );
    }
}
