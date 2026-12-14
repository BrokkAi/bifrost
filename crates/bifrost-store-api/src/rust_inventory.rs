use crate::snapshot::WorkspaceSnapshots;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_semantic_api::analyzer::semantic::{ids::StableDigest, read_ledger::LookupKind};
use git2::Oid;

/// Query-scoped rows retain the existing fact-source return shapes.
pub type RustBoundImplRow = (Oid, String, Option<u32>, Option<(Oid, u32, String)>);

/// Readiness failures are snapshot evidence, not operational store errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustInventoryIncomplete {
    SelectedRevisionMissing,
    SourceFactsUnsealed,
    WorkspaceSourceRefused,
    SummaryMembershipMissing,
    SummaryUnpublished,
    TopologyUnpublished,
    SummaryInventoryIncomplete,
    TopologyInventoryIncomplete,
}

/// One blob `AnalyzerStore::rust_macro_expansion_blobs` returns, with the
/// macro and its defining blob when it is there by a macro's name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct StoredMacroExpansionBlob {
    #[doc(hidden)]
    pub blob: Oid,
    #[doc(hidden)]
    pub via: Option<(String, Oid)>,
}

#[doc(hidden)]
pub enum RustInventoryRows {
    Bound(Vec<RustBoundImplRow>),
    Macros(Vec<StoredMacroExpansionBlob>),
    Unresolved(Vec<(Oid, String, Option<u32>)>),
    Imports(Vec<Oid>),
    ImportCandidates {
        blobs: Vec<Oid>,
        aliases: Vec<String>,
    },
    Occurrences(Vec<(Oid, u32)>),
}

#[doc(hidden)]
pub struct RustInventoryAnswer {
    pub rows: RustInventoryRows,
    pub digest: StableDigest,
    pub incomplete: Vec<RustInventoryIncomplete>,
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct RustInventoryReadiness(pub [bool; 8]);

impl RustInventoryReadiness {
    pub fn reasons(self, kind: LookupKind) -> Vec<RustInventoryIncomplete> {
        use RustInventoryIncomplete::*;
        let clauses = [
            SelectedRevisionMissing,
            SourceFactsUnsealed,
            WorkspaceSourceRefused,
            SummaryMembershipMissing,
            SummaryUnpublished,
            TopologyUnpublished,
            SummaryInventoryIncomplete,
            TopologyInventoryIncomplete,
        ];
        let count = if matches!(
            kind,
            LookupKind::RustBoundTraitImplInventory
                | LookupKind::RustTraitsImplementedByInventory
                | LookupKind::RustUnresolvedTraitImplInventory
        ) {
            8
        } else {
            3
        };
        clauses
            .into_iter()
            .zip(self.0)
            .take(count)
            .filter_map(|(reason, ready)| (!ready).then_some(reason))
            .collect()
    }

    pub fn allows_rows(self, kind: LookupKind) -> bool {
        self.0[0]
            && self.0[1]
            && (!matches!(
                kind,
                LookupKind::RustBoundTraitImplInventory
                    | LookupKind::RustTraitsImplementedByInventory
                    | LookupKind::RustUnresolvedTraitImplInventory
            ) || (self.0[4] && self.0[5]))
    }

    pub fn answer(
        self,
        kind: LookupKind,
        rows: RustInventoryRows,
        mut hash: CanonicalHasher,
    ) -> RustInventoryAnswer {
        let incomplete = self.reasons(kind);
        // The readiness projection is part of the replayed answer even when
        // no rows changed. Repairing a partial workspace invalidates its receipt.
        for reason in &incomplete {
            hash.field("incomplete", format!("{reason:?}").as_bytes());
        }
        RustInventoryAnswer {
            rows,
            digest: StableDigest::from_array(hash.finish()),
            incomplete,
        }
    }

    pub fn empty(self, kind: LookupKind) -> RustInventoryAnswer {
        let rows = match kind {
            LookupKind::RustBoundTraitImplInventory
            | LookupKind::RustTraitsImplementedByInventory => RustInventoryRows::Bound(Vec::new()),
            LookupKind::RustMacroExpansionInventory => RustInventoryRows::Macros(Vec::new()),
            LookupKind::RustUnresolvedTraitImplInventory => {
                RustInventoryRows::Unresolved(Vec::new())
            }
            LookupKind::RustModuleImportCandidateInventory => RustInventoryRows::ImportCandidates {
                blobs: Vec::new(),
                aliases: Vec::new(),
            },
            LookupKind::RustAliasBlobInventory => RustInventoryRows::Imports(Vec::new()),
            LookupKind::RustIdentifierOccurrenceInventory => {
                RustInventoryRows::Occurrences(Vec::new())
            }
            _ => unreachable!("not a Rust inventory"),
        };
        let mut hash = CanonicalHasher::new(b"bifrost-rust-unready-inventory:v1");
        hash.field("kind", format!("{kind:?}").as_bytes());
        self.answer(kind, rows, hash)
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Readiness evidence owned exclusively by one outer query. Each selected
    /// snapshot is checked once, independently of spelling and inventory shape.
    #[derive(Default)]
    pub struct RustInventoryReadinessMemo {
        pub readiness: brokk_bifrost_core::domain_memo::CertifyingSlot<
            SelectedSnapshots,
            RustInventoryReadiness,
        >,
    }
}

/// The exact selected snapshots the caller read: the authority of readiness.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedSnapshots(WorkspaceSnapshots);
impl brokk_bifrost_core::domain_memo::CertifiedAuthority for SelectedSnapshots {
    fn covers(&self, fill: &Self) -> bool {
        self == fill
    }
}
#[doc(hidden)]
pub struct SelectedSnapshotsWitness<'a>(pub &'a WorkspaceSnapshots);
impl brokk_bifrost_core::domain_memo::CertificationWitness for SelectedSnapshotsWitness<'_> {
    type Authority = SelectedSnapshots;
    fn authority(&self) -> SelectedSnapshots {
        SelectedSnapshots(self.0.clone())
    }
}
