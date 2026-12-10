//! Canonical sparse affine union functions over taint class sets.

use super::model::{SourceClassId, TaintClassId, TaintClassSet, TaintUniverse, TaintUniverseHash};
use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
use std::{error::Error, fmt};

/// Canonical sparse affine union function `G ∪ ⋃ R(class)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintEdgeFunction {
    generated: TaintClassSet,
    default_identity: bool,
    overrides: Box<[(TaintClassId, TaintClassSet)]>,
}

impl TaintEdgeFunction {
    pub fn identity(universe: &TaintUniverse) -> Self {
        Self {
            generated: universe.empty_set(),
            default_identity: true,
            overrides: Box::new([]),
        }
    }

    pub fn generate(classes: &TaintClassSet) -> Self {
        Self {
            generated: classes.clone(),
            default_identity: true,
            overrides: Box::new([]),
        }
    }

    pub fn kill(classes: &TaintClassSet) -> Self {
        let empty = classes.empty_like();
        let overrides = classes
            .iter_dense()
            .map(|class| (class, empty.clone()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            generated: empty,
            default_identity: true,
            overrides,
        }
    }

    /// Borrowed content check for the exact monotone removal of these classes.
    /// This compares a function's meaning, not the admission of its producer.
    pub fn is_kill_of(&self, classes: &TaintClassSet) -> bool {
        self.default_identity
            && self.generated.is_empty()
            && self.generated.universe() == classes.universe()
            && self.generated.class_count() == classes.class_count()
            && self
                .overrides
                .iter()
                .map(|(source, _)| *source)
                .eq(classes.iter_dense())
            && self.overrides.iter().all(|(_, targets)| {
                targets.is_empty()
                    && targets.universe() == classes.universe()
                    && targets.class_count() == classes.class_count()
            })
    }

    pub fn transform(
        universe: &TaintUniverse,
        mappings: impl IntoIterator<Item = (SourceClassId, TaintClassSet)>,
        preserve_unmapped: bool,
    ) -> Result<Self, TaintEdgeFunctionError> {
        let mut overrides = Vec::new();
        for (source, targets) in mappings {
            universe
                .validate_set(&targets)
                .map_err(|_| TaintEdgeFunctionError::UniverseMismatch)?;
            let source = universe
                .class_id(&source)
                .ok_or(TaintEdgeFunctionError::UniverseMismatch)?;
            overrides.push((source, targets));
        }
        overrides.sort_by_key(|(source, _)| *source);
        if overrides.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(TaintEdgeFunctionError::DuplicateTransformSource);
        }
        overrides.retain(|(source, targets)| {
            *targets != default_output(&universe.empty_set(), preserve_unmapped, *source)
        });
        Ok(Self {
            generated: universe.empty_set(),
            default_identity: preserve_unmapped,
            overrides: overrides.into_boxed_slice(),
        })
    }

    pub const fn class_count(&self) -> usize {
        self.generated.class_count()
    }

    /// Add this transfer function's stable semantic content to an identity.
    pub fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        digest.push(b"bifrost-taint-edge-function-v1");
        self.generated.push_stable_identity(digest);
        digest.push(&[u8::from(self.default_identity)]);
        digest.push(
            &u64::try_from(self.overrides.len())
                .expect("taint edge-function override count fits in u64")
                .to_le_bytes(),
        );
        for (source, targets) in self.overrides.iter() {
            digest.push(&source.get().to_le_bytes());
            targets.push_stable_identity(digest);
        }
    }

    pub const fn universe(&self) -> TaintUniverseHash {
        self.generated.universe()
    }

    #[doc(hidden)]
    pub const fn generated(&self) -> &TaintClassSet {
        &self.generated
    }

    #[doc(hidden)]
    pub const fn default_identity(&self) -> bool {
        self.default_identity
    }

    #[doc(hidden)]
    pub fn overrides(&self) -> &[(TaintClassId, TaintClassSet)] {
        &self.overrides
    }

    /// Owned leaf payload only; enclosing value or Arc storage is visited separately.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        self.generated.retained_heap(heap);
        heap.owned_slice(self.overrides.as_ref());
        for (_, targets) in &self.overrides {
            targets.retained_heap(heap);
        }
    }

    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        self.generated
            .retained_heap_bytes()
            .saturating_add(std::mem::size_of_val(&*self.overrides))
            .saturating_add(
                self.overrides
                    .iter()
                    .map(|(_, targets)| targets.retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
    }

    #[doc(hidden)]
    pub fn from_canonical_parts(
        universe: &TaintUniverse,
        generated: TaintClassSet,
        default_identity: bool,
        overrides: Vec<(TaintClassId, TaintClassSet)>,
    ) -> Result<Self, TaintEdgeFunctionError> {
        universe
            .validate_set(&generated)
            .map_err(|_| TaintEdgeFunctionError::UniverseMismatch)?;
        let mut previous = None;
        for (source, targets) in &overrides {
            universe
                .validate_class(*source)
                .map_err(|_| TaintEdgeFunctionError::UniverseMismatch)?;
            universe
                .validate_set(targets)
                .map_err(|_| TaintEdgeFunctionError::UniverseMismatch)?;
            if previous.is_some_and(|previous| previous >= *source) {
                return Err(TaintEdgeFunctionError::DuplicateTransformSource);
            }
            previous = Some(*source);
        }
        Ok(Self {
            generated,
            default_identity,
            overrides: overrides.into_boxed_slice(),
        })
    }

    pub fn apply(&self, value: &TaintClassSet) -> TaintClassSet {
        self.assert_value_compatible(value);
        let mut output = self.generated.clone();
        output.union_with(&self.apply_relation(value));
        output
    }

    /// Return the finite preimage of one output class.
    ///
    /// The taint domain is small enough to enumerate exactly. This is
    /// deliberately not implemented by swapping the sparse relation: a
    /// generated class is reachable from every input class, and a kill has no
    /// predecessor for the killed output. Keeping the enumeration here makes
    /// those cases explicit for the backward client.
    #[doc(hidden)]
    pub fn preimage_class(&self, output: TaintClassId) -> TaintClassSet {
        let mut input = self.generated.empty_like();
        let generated = self.generated.contains_dense(output);
        for index in 0..self.class_count() {
            let class =
                TaintClassId::try_from_index(index).expect("taint universe size was validated");
            if generated || self.output_for(class).contains_dense(output) {
                input.insert_dense(class);
            }
        }
        input
    }

    pub fn meet(&self, other: &Self) -> Self {
        self.assert_compatible(other);
        if self == other {
            return self.clone();
        }
        if self.default_identity == other.default_identity && self.overrides == other.overrides {
            return Self {
                generated: self.generated.union(&other.generated),
                default_identity: self.default_identity,
                overrides: self.overrides.clone(),
            };
        }
        let default_identity = self.default_identity || other.default_identity;
        self.combine_outputs(
            other,
            default_identity,
            |left, right| left.union(&right),
            self.generated.union(&other.generated),
        )
    }

    /// Compose in path order: apply `self`, then `second`.
    pub fn compose(&self, second: &Self) -> Self {
        self.assert_compatible(second);
        if self.is_identity() {
            return second.clone();
        }
        if second.is_identity() {
            return self.clone();
        }
        if self.relation_is_identity() {
            let mut result = second.clone();
            result.generated = second.apply(&self.generated);
            return result;
        }
        if second.relation_is_identity() {
            let mut result = self.clone();
            result.generated.union_with(&second.generated);
            return result;
        }
        let default_identity = self.default_identity && second.default_identity;
        let mut overrides = Vec::new();
        for index in 0..self.class_count() {
            let class =
                TaintClassId::try_from_index(index).expect("taint universe size was validated");
            let output = second.apply_relation(&self.output_for(class));
            if output != default_output(&self.generated, default_identity, class) {
                overrides.push((class, output));
            }
        }
        Self {
            generated: second.apply(&self.generated),
            default_identity,
            overrides: overrides.into_boxed_slice(),
        }
    }

    fn apply_relation(&self, value: &TaintClassSet) -> TaintClassSet {
        self.assert_value_compatible(value);
        let mut output = if self.default_identity {
            value.clone()
        } else {
            self.generated.empty_like()
        };
        if self.default_identity {
            for (source, _) in &self.overrides {
                if value.contains_dense(*source) {
                    output.remove_dense(*source);
                }
            }
        }
        for (source, targets) in &self.overrides {
            if !value.contains_dense(*source) {
                continue;
            }
            output.union_with(targets);
        }
        output
    }

    #[doc(hidden)]
    pub fn output_for(&self, class: TaintClassId) -> TaintClassSet {
        self.overrides
            .binary_search_by_key(&class, |(source, _)| *source)
            .ok()
            .map_or_else(
                || default_output(&self.generated, self.default_identity, class),
                |index| {
                    self.overrides
                        .get(index)
                        .expect("binary search returned a live override")
                        .1
                        .clone()
                },
            )
    }

    fn combine_outputs(
        &self,
        other: &Self,
        default_identity: bool,
        combine: impl Fn(TaintClassSet, TaintClassSet) -> TaintClassSet,
        generated: TaintClassSet,
    ) -> Self {
        let mut overrides = Vec::new();
        for index in 0..self.class_count() {
            let class =
                TaintClassId::try_from_index(index).expect("taint universe size was validated");
            let output = combine(self.output_for(class), other.output_for(class));
            if output != default_output(&self.generated, default_identity, class) {
                overrides.push((class, output));
            }
        }
        Self {
            generated,
            default_identity,
            overrides: overrides.into_boxed_slice(),
        }
    }

    #[doc(hidden)]
    pub fn is_identity(&self) -> bool {
        self.generated.is_empty() && self.relation_is_identity()
    }

    fn relation_is_identity(&self) -> bool {
        self.default_identity && self.overrides.is_empty()
    }

    fn assert_value_compatible(&self, value: &TaintClassSet) {
        super::model::assert_class_sets_compatible(
            &self.generated,
            value,
            "taint edge function and value require one universe",
        );
    }

    fn assert_compatible(&self, other: &Self) {
        super::model::assert_class_sets_compatible(
            &self.generated,
            &other.generated,
            "taint edge functions require one universe",
        );
    }
}

fn default_output(
    prototype: &TaintClassSet,
    default_identity: bool,
    class: TaintClassId,
) -> TaintClassSet {
    let mut output = prototype.empty_like();
    if default_identity {
        output.insert_dense(class);
    }
    output
}

/// Why a transfer function could not be built from caller-supplied parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintEdgeFunctionError {
    UniverseMismatch,
    DuplicateTransformSource,
}

impl fmt::Display for TaintEdgeFunctionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UniverseMismatch => {
                formatter.write_str("taint transfer uses a different universe")
            }
            Self::DuplicateTransformSource => {
                formatter.write_str("taint transform repeats one source class")
            }
        }
    }
}

impl Error for TaintEdgeFunctionError {}

#[cfg(test)]
mod tests {
    use super::{TaintEdgeFunction, TaintEdgeFunctionError};
    use crate::taint::model::{SourceClassId, TaintClassId, TaintUniverse};

    #[test]
    fn canonical_parts_reject_out_of_range_override_source() {
        let universe = TaintUniverse::new(vec![SourceClassId::new("source").unwrap()]).unwrap();
        let invalid_source = TaintClassId::try_from_index(1).unwrap();

        let result = TaintEdgeFunction::from_canonical_parts(
            &universe,
            universe.empty_set(),
            true,
            vec![(invalid_source, universe.empty_set())],
        );

        assert_eq!(result, Err(TaintEdgeFunctionError::UniverseMismatch));
    }
}
