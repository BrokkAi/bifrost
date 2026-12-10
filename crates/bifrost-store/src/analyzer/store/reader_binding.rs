//! Currency for one selected reader and established main snapshot.
//!
//! The token lives in `brokk-bifrost-store-api`; only the store compares its
//! schema lease against a connection.

use super::cache_budget::StoreCacheBudget;
use super::schema_lease::lease_matches;

pub use brokk_bifrost_store_api::reader_binding::ReaderBinding;
pub(super) use brokk_bifrost_store_api::reader_binding::ReaderBindingAuthority;
use brokk_bifrost_store_api::reader_binding::ReaderBindingMinter;

static MINTER: std::sync::OnceLock<ReaderBindingMinter> = std::sync::OnceLock::new();

/// Link-time receiver for the capability that issues and inspects established
/// bindings. Only `brokk-bifrost-store-api` calls it, and only with its own
/// private token, so no crate that merely depends on the store can forge a
/// binding.
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_receive_reader_binding_minter_v1(minter: ReaderBindingMinter) {
    let _ = MINTER.set(minter);
}

pub(super) fn minter() -> ReaderBindingMinter {
    if let Some(&minter) = MINTER.get() {
        return minter;
    }
    brokk_bifrost_store_api::reader_binding::deliver_reader_binding_minter_to_store();
    *MINTER
        .get()
        .expect("brokk-bifrost-store must receive its ReaderBindingMinter")
}

/// True while `conn`'s schema is the one `binding` was captured under. TEMP DDL
/// inside an open transaction moves neither the transaction nor the snapshot
/// epoch, so the epochs alone cannot say that a view a compute read through was
/// redefined.
pub(crate) fn binding_matches_schema(
    binding: &ReaderBinding,
    conn: &rusqlite::Connection,
    budget: &StoreCacheBudget,
) -> bool {
    minter()
        .schema_lease(binding)
        .is_some_and(|lease| lease_matches(lease, conn, budget))
}
