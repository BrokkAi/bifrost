//! Backend access to shared CVSS identity validation.

#[cfg(test)]
pub(super) use brokk_bifrost_policy_api::variant_id;
pub(super) use brokk_bifrost_policy_api::{evidence_set_hash, update_field};

#[cfg(test)]
use super::CvssEvidenceContentHash;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_set_hash_is_order_and_duplicate_independent() {
        let one = CvssEvidenceContentHash::from_bytes([1; 32]);
        let two = CvssEvidenceContentHash::from_bytes([2; 32]);
        assert_eq!(
            evidence_set_hash([one, two, one]),
            evidence_set_hash([two, one])
        );
        assert_ne!(evidence_set_hash([one]), evidence_set_hash([two]));
    }
}
