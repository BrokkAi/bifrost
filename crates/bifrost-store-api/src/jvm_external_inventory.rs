/// Result of an uncertified inventory write for one provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JvmExternalInventoryWrite {
    Written,
    AlreadyPresent,
    Sealed,
}
