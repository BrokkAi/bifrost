//! Currency for one selected reader and established main snapshot.
//!
//! The binding is an opaque token: only the store that issued it can say what
//! its fields mean. Consumers compare, clone and ask what it proves.

use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_semantic_api::analyzer::semantic::derivation::DerivationRevision;

/// What a connection's main schema was. A read-only main cannot run DDL, so no
/// rollback can repeat a version for a different main schema; a writable main
/// can roll its own DDL back to an equal version, so it is compared by content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum MainSchema {
    Version(i64),
    Digest([u8; 32]),
}

/// What a connection's schema was: the main schema, and the TEMP schema
/// without the rows the store's closed fixed-schema list creates lazily.
/// Equality is currency. The store captures and compares it against a
/// connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct SchemaLease {
    pub main: MainSchema,
    pub temp: [u8; 32],
}

/// A validated lease on one reader's selected main snapshot. An unestablished
/// binding cannot certify a derivation. Attached databases, the semantic
/// catalog and models require independent proofs from the later capture slice.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ReaderBinding {
    lease: Option<Lease>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Lease {
    reader_request: u64,
    transaction_epoch: u64,
    read_snapshot_epoch: u64,
    routing: [u8; 32],
    selection: [u8; 32],
    main_data_version: i64,
    schema: SchemaLease,
    unowned_changes: u64,
    total_changes: u64,
    scope: [u8; 32],
    stage: (u64, u64),
    authority: ReaderBindingAuthority,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum ReaderBindingAuthority {
    Full {
        main_only: bool,
        configuration_only: bool,
        published_rust_summary: bool,
    },
    RustTopologyCoverage {
        reusable: bool,
    },
}

impl ReaderBinding {
    pub fn unestablished() -> Self {
        Self { lease: None }
    }

    /// True only for an unchanged, unscoped selection with no staged content.
    pub fn proves_main_selection(&self) -> bool {
        self.lease.as_ref().is_some_and(|lease| {
            matches!(
                lease.authority,
                ReaderBindingAuthority::Full {
                    main_only: true,
                    ..
                }
            )
        })
    }

    pub fn proves_configuration_selection(&self) -> bool {
        self.lease.as_ref().is_some_and(|lease| {
            matches!(
                lease.authority,
                ReaderBindingAuthority::Full {
                    configuration_only: true,
                    ..
                }
            )
        })
    }

    /// Authority only for the published Rust topology coverage derivation.
    pub fn proves_published_rust_topology_coverage(&self) -> bool {
        self.lease.as_ref().is_some_and(|lease| {
            matches!(
                lease.authority,
                ReaderBindingAuthority::RustTopologyCoverage { reusable: true }
            )
        })
    }

    /// True when the binding has no overlays, no unapproved direct temp writes,
    /// and a current published Rust placement epoch, even if the operation
    /// narrowed scope mounts, staged capsule rows, or used reverse scratch rows.
    pub fn proves_published_rust_summary(&self) -> bool {
        self.lease.as_ref().is_some_and(|lease| {
            matches!(
                lease.authority,
                ReaderBindingAuthority::Full {
                    main_only: true,
                    ..
                } | ReaderBindingAuthority::Full {
                    published_rust_summary: true,
                    ..
                }
            )
        })
    }
}

impl DerivationRevision for ReaderBinding {
    fn is_established(&self) -> bool {
        self.lease.is_some()
    }
}

impl RetainedBytes for ReaderBinding {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// Store-only capability authorizing issuance and internal inspection of
/// established `ReaderBinding` leases. Cannot be constructed outside
/// `brokk-bifrost-store-api` and is delivered solely to `brokk-bifrost-store`'s
/// crate-private link-time receiver.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct ReaderBindingMinter {
    _private: (),
}

/// Hand the minter to `brokk-bifrost-store`'s private receiver. Nothing is
/// returned, so no other crate can obtain one.
///
/// `#[inline]` keeps the reference to the receiver out of this crate's object
/// code: rustc emits an inlinable function only in the crates that call it,
/// and only `brokk-bifrost-store`, which defines the receiver, does. A
/// non-inline body lands in a store-api object file that other code pulls in,
/// and MSVC then fails every binary that links store-api without the store
/// (LNK2019), where ELF and Mach-O linkers drop the unused reference.
#[doc(hidden)]
#[inline]
pub fn deliver_reader_binding_minter_to_store() {
    unsafe extern "Rust" {
        safe fn __brokk_bifrost_store_receive_reader_binding_minter_v1(minter: ReaderBindingMinter);
    }
    __brokk_bifrost_store_receive_reader_binding_minter_v1(ReaderBindingMinter { _private: () });
}

impl ReaderBindingMinter {
    #[allow(clippy::too_many_arguments)]
    pub fn from_lease(
        &self,
        reader_request: u64,
        transaction_epoch: u64,
        read_snapshot_epoch: u64,
        routing: [u8; 32],
        selection: [u8; 32],
        main_data_version: i64,
        unowned_changes: u64,
        schema: SchemaLease,
        total_changes: u64,
        scope: [u8; 32],
        stage: (u64, u64),
        authority: ReaderBindingAuthority,
    ) -> ReaderBinding {
        ReaderBinding {
            lease: Some(Lease {
                reader_request,
                transaction_epoch,
                read_snapshot_epoch,
                routing,
                selection,
                main_data_version,
                schema,
                unowned_changes,
                total_changes,
                scope,
                stage,
                authority,
            }),
        }
    }

    /// The schema `binding` was captured under, for the owner's loan.
    pub fn schema_lease<'a>(&self, binding: &'a ReaderBinding) -> Option<&'a SchemaLease> {
        binding.lease.as_ref().map(|lease| &lease.schema)
    }

    pub fn matches_configuration_route_recipe(
        &self,
        binding: &ReaderBinding,
        routing: [u8; 32],
        selection: [u8; 32],
        scope: [u8; 32],
        stage: (u64, u64),
    ) -> bool {
        binding.proves_configuration_selection()
            && Self::matches_route_recipe(binding, routing, selection, scope, stage)
    }

    pub fn matches_declared_route_recipe(
        &self,
        binding: &ReaderBinding,
        routing: [u8; 32],
        selection: [u8; 32],
        scope: [u8; 32],
        stage: (u64, u64),
    ) -> bool {
        binding.proves_main_selection()
            && Self::matches_route_recipe(binding, routing, selection, scope, stage)
    }

    fn matches_route_recipe(
        binding: &ReaderBinding,
        routing: [u8; 32],
        selection: [u8; 32],
        scope: [u8; 32],
        stage: (u64, u64),
    ) -> bool {
        binding.lease.as_ref().is_some_and(|lease| {
            lease.routing == routing
                && lease.selection == selection
                && lease.scope == scope
                && lease.stage == stage
        })
    }

    /// A pause ends the transaction even if a later resume recreates an
    /// otherwise equal selected snapshot. A scope or direct stage write inside
    /// the transaction changes what its reads see without ending it, so the
    /// scope and stage epochs must also be unchanged.
    pub fn matches_read_state(
        &self,
        binding: &ReaderBinding,
        reader_request: u64,
        transaction_epoch: u64,
        read_snapshot_epoch: u64,
        scope: [u8; 32],
        stage: (u64, u64),
    ) -> bool {
        binding.lease.as_ref().is_some_and(|lease| {
            lease.reader_request == reader_request
                && lease.transaction_epoch == transaction_epoch
                && lease.read_snapshot_epoch == read_snapshot_epoch
                && lease.scope == scope
                && lease.stage == stage
        })
    }
}

impl std::fmt::Debug for ReaderBinding {
    // Opaque on purpose: the coordinates and schema are what a forger would
    // need, so only the public predicates are printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderBinding")
            .field("established", &self.lease.is_some())
            .field("main_selection", &self.proves_main_selection())
            .field(
                "configuration_selection",
                &self.proves_configuration_selection(),
            )
            .field(
                "published_rust_topology_coverage",
                &self.proves_published_rust_topology_coverage(),
            )
            .field(
                "published_rust_summary",
                &self.proves_published_rust_summary(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unestablished_binding_proves_nothing() {
        let binding = ReaderBinding::unestablished();
        assert!(!binding.is_established());
        assert!(!binding.proves_main_selection());
        assert!(!binding.proves_configuration_selection());
        assert!(!binding.proves_published_rust_topology_coverage());
        assert!(!binding.proves_published_rust_summary());
    }

    #[test]
    fn debug_prints_only_the_public_predicates() {
        let minter = ReaderBindingMinter { _private: () };
        let binding = minter.from_lease(
            0x1234_5678,
            0x2345_6789,
            0x3456_789a,
            [0xAB; 32],
            [0xCD; 32],
            0x4567_89ab,
            0x5678_9abc,
            SchemaLease {
                main: MainSchema::Digest([0xEF; 32]),
                temp: [0x99; 32],
            },
            0x6789_abcd,
            [0x77; 32],
            (0x7890, 0x8901),
            ReaderBindingAuthority::Full {
                main_only: true,
                configuration_only: false,
                published_rust_summary: false,
            },
        );
        assert!(binding.is_established());
        let text = format!("{binding:?}");
        assert!(text.contains("established: true"), "{text}");
        assert!(text.contains("main_selection: true"), "{text}");
        assert!(text.contains("configuration_selection: false"), "{text}");
        assert!(
            text.contains("published_rust_topology_coverage: false"),
            "{text}"
        );
        assert!(text.contains("published_rust_summary: true"), "{text}");
        for leaked in [
            "lease",
            "schema",
            "Schema",
            "Digest",
            "reader_request",
            "routing",
            "scope",
            "stage",
            "305419896",
            "171",
            "205",
            "239",
            "153",
            "119",
        ] {
            assert!(!text.contains(leaked), "{leaked} leaked: {text}");
        }
        assert_eq!(
            minter.schema_lease(&binding).map(|lease| lease.temp),
            Some([0x99; 32])
        );
    }
}
