use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest;
pub use brokk_bifrost_semantic_api::analyzer::semantic::read_ledger::*;
const READ_SET_DOMAIN: &[u8] = b"bifrost-read-ledger:set:v1";
/// The digest of one complete read set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadSetDigest(StableDigest);
impl ReadSetDigest {
    pub const fn from_digest(digest: StableDigest) -> Self {
        Self(digest)
    }

    pub const fn digest(self) -> StableDigest {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}
impl std::fmt::Display for ReadSetDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}
/// The digest of one read set held as a slice rather than as a live ledger.
///
/// A verifier holds a published unit's keys, not the ledger that recorded
/// them, and still has to name the unit by what it read; a persisted row does
/// the same. Sorting here rather than trusting the caller's order is what
/// makes the two digests equal.
pub fn read_set_digest(keys: &[ReadKey]) -> ReadSetDigest {
    let mut sorted = keys.to_vec();
    canonicalize_read_keys(&mut sorted);
    canonical_read_set_digest(&sorted)
}

/// Retain the canonical root used for identity without keeping a capture DAG.
/// The work count includes key visits and a deterministic sort allowance; callers charge it
/// to their existing request budget. Ownership avoids a second key clone.
#[doc(hidden)]
pub fn retained_read_set(
    mut keys: Vec<ReadKey>,
) -> (std::sync::Arc<[ReadKey]>, ReadSetDigest, usize) {
    let work = canonicalize_read_keys(&mut keys);
    let digest = canonical_read_set_digest(&keys);
    (keys.into(), digest, work)
}

fn canonicalize_read_keys(keys: &mut Vec<ReadKey>) -> usize {
    // Gathering is charged by the ledger's existing traversal. Charge two
    // visits per key and a cardinality-based sorting allowance, independent of
    // the hash iteration order and the sort implementation's comparisons.
    let n = keys.len();
    let sort_levels = usize::BITS - n.saturating_sub(1).leading_zeros();
    let work = n
        .saturating_mul(2)
        .saturating_add(n.saturating_mul(sort_levels as usize));
    keys.sort();
    keys.dedup();
    work
}

fn canonical_read_set_digest(sorted: &[ReadKey]) -> ReadSetDigest {
    let mut hasher = CanonicalHasher::new(READ_SET_DOMAIN);
    hasher.value(
        &u64::try_from(sorted.len())
            .expect("usize fits u64 on supported targets")
            .to_be_bytes(),
    );
    for key in sorted {
        key.push_canonical(&mut hasher);
    }
    ReadSetDigest::from_digest(StableDigest::from_array(hasher.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17606: hash iteration order changed retained read-set budget work"
    )]
    fn retained_work_is_independent_of_key_order() {
        let keys: Vec<_> = (0..16)
            .map(|i| ReadKey::Models(StableDigest::from_array([i; 32])))
            .collect();
        let mut shuffled = keys.clone();
        shuffled.rotate_left(5);
        shuffled.swap(1, 12);
        let (first, digest, work) = retained_read_set(keys);
        let (second, other_digest, other_work) = retained_read_set(shuffled);
        assert_eq!(first, second);
        assert_eq!(digest, other_digest);
        assert_eq!(work, other_work);
        assert!(work > 0);
    }
}
