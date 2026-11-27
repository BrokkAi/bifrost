//! Rust dependency-evidence vocabulary shared by evidence producers and query
//! validation.

/// Toolchain and build-target rows; the package is always `rust`.
pub const RUST_TOOLCHAIN_ECOSYSTEM: &str = "rust-toolchain";

/// Every `cargo.lock_association` value: what `associate` returns for a
/// declaration, which an owned direct lock row inherits, plus `transitive` for
/// the lock instances that direct instance reaches.
pub const CARGO_LOCK_ASSOCIATIONS: [&str; 4] = ["exact", "transitive", "ambiguous", "unresolved"];
