//! The pointer and reference layers around a type, and changes to them.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

/// The pointer and reference layers a value's type carries around its nominal
/// identity. References are counted among the layers, so `&*const T` has two
/// layers of which one is a reference. The order between a pointer and a
/// reference is not represented; the order among references is, because each
/// one is shared or mutable.
///
/// There is no default mutability. A producer that cannot tell `&T` from
/// `&mut T` has no layers to publish and must report a gap instead.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypeLayers {
    indirection: u32,
    references: u32,
    /// Bit `i` is set when the `i`th reference, counted from the innermost, is
    /// `&mut`. Bits at `references` and above are clear.
    mutable_references: u32,
}

impl TypeLayers {
    /// A growing cycle can generate both mutabilities at every layer.
    /// Six layers bound the combinations to 2^7 - 1 = 127 per type, about
    /// the old depth limit before each reference carried a mutability bit.
    pub const MAX_REFERENCES: u32 = 6;

    pub const NONE: Self = Self::pointers(0);
    /// `&T`.
    pub const SHARED_REFERENCE: Self = Self {
        indirection: 1,
        references: 1,
        mutable_references: 0,
    };
    /// `&mut T`.
    pub const MUTABLE_REFERENCE: Self = Self {
        mutable_references: 1,
        ..Self::SHARED_REFERENCE
    };

    /// Layers that are all pointers, such as Go `**T`.
    pub const fn pointers(depth: u32) -> Self {
        Self {
            indirection: depth,
            references: 0,
            mutable_references: 0,
        }
    }

    /// `None` when the counts do not describe any type: more references than
    /// layers, more than [`Self::MAX_REFERENCES`], or a mutable reference that
    /// is not there.
    pub const fn from_counts(
        indirection: u32,
        references: u32,
        mutable_references: u32,
    ) -> Option<Self> {
        if references > indirection
            || references > Self::MAX_REFERENCES
            || mutable_references >> references != 0
        {
            return None;
        }
        Some(Self {
            indirection,
            references,
            mutable_references,
        })
    }

    /// All layers, references included.
    pub const fn indirection(self) -> u32 {
        self.indirection
    }

    pub const fn references(self) -> u32 {
        self.references
    }

    /// The bit set [`Self::from_counts`] takes.
    pub const fn mutable_references(self) -> u32 {
        self.mutable_references
    }

    /// Whether each reference is `&mut`, from the innermost out.
    pub fn reference_mutability(self) -> impl DoubleEndedIterator<Item = bool> {
        (0..self.references).map(move |i| self.mutable_references >> i & 1 == 1)
    }

    pub const fn is_empty(self) -> bool {
        self.indirection == 0
    }

    pub const fn is_only_references(self) -> bool {
        self.indirection > 0 && self.references == self.indirection
    }

    /// These layers written around a type that already carries `inner`. `None`
    /// when the result has too many layers to represent.
    pub fn around(self, inner: Self) -> Option<Self> {
        let references = self.references.checked_add(inner.references)?;
        if references > Self::MAX_REFERENCES {
            return None;
        }
        Some(Self {
            indirection: self.indirection.checked_add(inner.indirection)?,
            references,
            mutable_references: inner.mutable_references
                | (self.mutable_references << inner.references),
        })
    }

    /// What remains under exactly the outer layers `outer`. `None` when these
    /// layers do not start with them, so `&mut T` is not under `&`.
    pub fn under(self, outer: Self) -> Option<Self> {
        let (split, inner) = self.split_references(outer.references)?;
        if split != outer.reference_layers() {
            return None;
        }
        Some(Self {
            indirection: self
                .pointer_count()
                .checked_sub(outer.pointer_count())?
                .checked_add(inner.references)?,
            ..inner
        })
    }

    /// These layers less `outer`, where a value of these layers is passed to a
    /// parameter written with `outer`. An outermost `&mut T` reborrows as the
    /// `&T` a parameter asks for. No other layer converts.
    fn under_parameter(self, outer: Self) -> Option<Self> {
        self.under(outer).or_else(|| {
            let outermost = 1 << outer.references.checked_sub(1)?;
            if outer.mutable_references & outermost != 0 {
                return None;
            }
            self.under(Self {
                mutable_references: outer.mutable_references | outermost,
                ..outer
            })
        })
    }

    const fn pointer_count(self) -> u32 {
        self.indirection - self.references
    }

    const fn reference_layers(self) -> Self {
        Self {
            indirection: self.references,
            ..self
        }
    }

    /// The outermost `count` references and the references inside them.
    fn split_references(self, count: u32) -> Option<(Self, Self)> {
        let inner = self.references.checked_sub(count)?;
        let bits = self.mutable_references;
        let layers = |references, mutable_references| Self {
            indirection: references,
            references,
            mutable_references,
        };
        Some((
            layers(count, bits >> inner),
            layers(inner, bits & ((1 << inner) - 1)),
        ))
    }
}

// A type without a mutable reference keeps the text and hash input it had
// before mutability was recorded.
impl fmt::Debug for TypeLayers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("TypeLayers");
        s.field("indirection", &self.indirection)
            .field("references", &self.references);
        if self.mutable_references != 0 {
            s.field(
                "mutable_references",
                &format_args!("{:#b}", self.mutable_references),
            );
        }
        s.finish()
    }
}

impl Hash for TypeLayers {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.indirection.hash(state);
        self.references.hash(state);
        if self.mutable_references != 0 {
            b"mutable-references".hash(state);
            self.mutable_references.hash(state);
        }
    }
}

/// A change to a type's layers: remove the outer layers `strip`, then add
/// `push` around what remains.
///
/// A pointer that is both removed and added cancels. A reference does not:
/// `fn f<T>(x: &mut T) -> &T` strips `&mut` and pushes `&`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LayerChange {
    strip: TypeLayers,
    push: TypeLayers,
}

impl LayerChange {
    pub const NONE: Self = Self::push(TypeLayers::NONE);

    pub const fn push(layers: TypeLayers) -> Self {
        Self {
            strip: TypeLayers::NONE,
            push: layers,
        }
    }

    pub const fn strip(layers: TypeLayers) -> Self {
        Self {
            strip: layers,
            push: TypeLayers::NONE,
        }
    }

    /// Add this many pointers, or remove them when negative.
    pub fn pointers(delta: i64) -> Option<Self> {
        let layers = TypeLayers::pointers(u32::try_from(delta.unsigned_abs()).ok()?);
        Some(if delta < 0 {
            Self::strip(layers)
        } else {
            Self::push(layers)
        })
    }

    pub const fn is_empty(self) -> bool {
        self.strip.is_empty() && self.push.is_empty()
    }

    pub const fn stripped(self) -> TypeLayers {
        self.strip
    }

    pub const fn pushed(self) -> TypeLayers {
        self.push
    }

    /// The layers this change adds, when it removes none.
    pub const fn pushed_only(self) -> Option<TypeLayers> {
        if self.strip.is_empty() {
            Some(self.push)
        } else {
            None
        }
    }

    pub const fn indirection_delta(self) -> i64 {
        self.push.indirection as i64 - self.strip.indirection as i64
    }

    pub const fn reference_delta(self) -> i64 {
        self.push.references as i64 - self.strip.references as i64
    }

    /// Whether the two signed deltas say everything about this change. When
    /// they do not, its text and digests must also name both sides.
    pub const fn determined_by_deltas(self) -> bool {
        (self.strip.references == 0 || self.push.references == 0)
            && self.strip.mutable_references == 0
            && self.push.mutable_references == 0
    }

    /// `None` when `layers` does not start with the stripped layers or the
    /// result has too many. An outermost `&mut` also satisfies a stripped `&`,
    /// as an argument reborrows for its parameter.
    pub fn apply(self, layers: TypeLayers) -> Option<TypeLayers> {
        self.push.around(layers.under_parameter(self.strip)?)
    }

    /// This change followed by `next`. `None` when `next` cannot follow it.
    pub fn then(self, next: Self) -> Option<Self> {
        // `next` first removes references this change added. Any it still has
        // to remove lay inside the ones this change removed.
        let added = self.push.references.min(next.strip.references);
        let (from_push, from_value) = next.strip.split_references(added)?;
        let kept = self.push.reference_layers().under_parameter(from_push)?;
        let strip = self.strip.reference_layers().around(from_value)?;
        let push = next.push.reference_layers().around(kept)?;
        let pointers = Self::pointers(self.pointer_delta() + next.pointer_delta())?;
        Some(Self {
            strip: strip.around(pointers.strip)?,
            push: push.around(pointers.push)?,
        })
    }

    const fn pointer_delta(self) -> i64 {
        self.push.pointer_count() as i64 - self.strip.pointer_count() as i64
    }
}

impl Ord for LayerChange {
    fn cmp(&self, other: &Self) -> Ordering {
        let key = |change: &Self| {
            (
                change.indirection_delta(),
                change.reference_delta(),
                change.strip,
                change.push,
            )
        };
        key(self).cmp(&key(other))
    }
}

impl PartialOrd for LayerChange {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shape with up to one pointer and `references` references.
    fn shapes(references: u32) -> Vec<TypeLayers> {
        (0..=1)
            .flat_map(|pointers| (0..=references).map(move |refs| (pointers, refs)))
            .flat_map(|(pointers, refs)| {
                (0..1 << refs).map(move |mutable| {
                    TypeLayers::from_counts(pointers + refs, refs, mutable).unwrap()
                })
            })
            .collect()
    }

    /// Composing two changes agrees with applying them in turn, wherever both
    /// give an answer, and composition is associative.
    #[test]
    fn composed_changes_agree_with_changes_in_turn() {
        let changes = shapes(2)
            .into_iter()
            .flat_map(|strip| shapes(2).into_iter().map(move |push| (strip, push)))
            .map(|(strip, push)| {
                LayerChange::strip(strip)
                    .then(LayerChange::push(push))
                    .unwrap()
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut compared = 0;
        for (&first, &second) in changes
            .iter()
            .flat_map(|first| changes.iter().map(move |second| (first, second)))
        {
            let composed = first.then(second);
            for layers in shapes(4) {
                let in_turn = first.apply(layers).and_then(|next| second.apply(next));
                let at_once = composed.and_then(|change| change.apply(layers));
                if let (Some(in_turn), Some(at_once)) = (in_turn, at_once) {
                    assert_eq!(in_turn, at_once, "{first:?}, {second:?} on {layers:?}");
                    compared += 1;
                }
            }
            if let Some(composed) = composed {
                assert_eq!(
                    (composed.indirection_delta(), composed.reference_delta()),
                    (
                        first.indirection_delta() + second.indirection_delta(),
                        first.reference_delta() + second.reference_delta()
                    )
                );
            }
        }
        assert!(compared > 1_000, "{compared}");
    }

    #[test]
    fn a_reference_keeps_its_mutability_and_position() {
        let (shared, mutable) = (TypeLayers::SHARED_REFERENCE, TypeLayers::MUTABLE_REFERENCE);
        // `& &mut T` and `&mut &T`.
        let shared_mutable = shared.around(mutable).unwrap();
        let mutable_shared = mutable.around(shared).unwrap();
        assert_ne!(shared_mutable, mutable_shared);
        assert!(shared_mutable.reference_mutability().eq([true, false]));
        assert_eq!(shared_mutable.under(shared), Some(mutable));
        assert_eq!(shared_mutable.under(mutable), None);

        // An argument reborrows for its parameter at the outermost layer only.
        let strip = LayerChange::strip;
        assert_eq!(strip(shared).apply(mutable_shared), Some(shared));
        assert_eq!(strip(mutable).apply(shared_mutable), None);
        let both = shared.around(shared).unwrap();
        assert_eq!(strip(both).apply(mutable_shared), Some(TypeLayers::NONE));
        assert_eq!(strip(both).apply(shared_mutable), None);

        // `fn freeze<T>(x: &mut T) -> &T` is not the identity.
        let freeze = strip(mutable).then(LayerChange::push(shared)).unwrap();
        assert_eq!(freeze.apply(mutable), Some(shared));
        assert!(!freeze.is_empty() && !freeze.determined_by_deltas());
    }

    #[test]
    fn reference_layers_stop_at_the_limit() {
        let max = TypeLayers::MAX_REFERENCES;
        let full = TypeLayers::from_counts(max, max, (1 << max) - 1).unwrap();
        assert_eq!(TypeLayers::SHARED_REFERENCE.around(full), None);
        assert_eq!(full.around(TypeLayers::NONE), Some(full));
        assert_eq!(TypeLayers::NONE.around(full), Some(full));
        assert_eq!(full.under(full), Some(TypeLayers::NONE));
        assert_eq!(full.under(TypeLayers::NONE), Some(full));
        assert_eq!(TypeLayers::from_counts(max + 1, max + 1, 0), None);
        assert_eq!(TypeLayers::from_counts(2, 1, 0b10), None);
    }
}
