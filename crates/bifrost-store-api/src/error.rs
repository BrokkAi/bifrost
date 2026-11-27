//! The error and result types every store contract reports.
//!
//! `StoreError` carries a message and a kind, never a database handle or a
//! driver error, so a contract in this crate can return it without a database
//! dependency.

pub use brokk_bifrost_core::analyzer::store_error::{StoreError, StoreErrorKind};

pub type Result<T> = std::result::Result<T, StoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_is_a_distinct_kind() {
        assert!(StoreError::cancelled("stopped").is_cancelled());
        assert!(!StoreError::new("failed").is_cancelled());
    }
}
