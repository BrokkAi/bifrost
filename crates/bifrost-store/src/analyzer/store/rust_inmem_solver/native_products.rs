//! Assemble the native worker's derived products in its owned spool.

use brokk_bifrost_core::retention_budget::RetentionBudget;
use sha2::{Digest, Sha256};

use super::digest_and_spool as output;
use super::gap_aggregation::{BlobIdentity, GapAggregator};
use super::stage1::Solver;
use crate::analyzer::store::rust_crates::derivation::{
    binding_authority, spool_binding_name_coverage,
};
use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
use crate::analyzer::store::{Result, StoreError};

/// Collect settled graph products, recording foreign reads through the solver
/// bridge. The caller decides whether newly demanded units require a retry.
pub(in crate::analyzer::store) fn collect(
    conn: &rusqlite::Connection,
    solver: &mut Solver<'_>,
    spool: &OwnedRows,
    cfg: &str,
    owner: &RetentionBudget,
    blob_identity: &impl Fn(i64) -> Option<BlobIdentity>,
) -> Result<[u8; 32]> {
    let _total = crate::profiling::scope("rust_inmem.collect_products");
    let cancellation = solver.foreign.cancellation();
    let stage = crate::profiling::scope("rust_inmem.collect_graphs");
    let core = {
        let _scope = crate::profiling::scope("rust_inmem.collect_graphs.core_witnesses");
        solver.derive_core_witnesses(owner)?
    };
    let routes = {
        let _scope = crate::profiling::scope("rust_inmem.collect_graphs.routes");
        solver.derive_routes(owner)?
    };
    let surface = {
        let _scope = crate::profiling::scope("rust_inmem.collect_graphs.public_surface");
        solver.derive_public_surface(&routes, owner)?
    };
    if !surface.graph().unavailable_units.is_empty() {
        return Err(StoreError::corrupt(
            "DemandsChanged: Rust public surface needs a frontier retry",
        ));
    }
    let impls = {
        let _scope = crate::profiling::scope("rust_inmem.collect_graphs.impl_products");
        solver.derive_impl_products(&routes, owner)?
    };
    if impls.chase().unavailable().next().is_some() {
        return Err(StoreError::corrupt(
            "DemandsChanged: Rust implementation chase needs a frontier retry",
        ));
    }
    drop(stage);
    let stage = crate::profiling::scope("rust_inmem.collect_authority");
    let authority = solver.derive_authority_witnesses(owner)?;
    let explicit_seeds = solver.derive_explicit_name_seeds(&authority, owner)?;
    let foreign_blockers = solver.derive_foreign_owner_blockers(&authority, owner)?;
    let glob_blockers = solver.derive_incomplete_glob_blockers(cfg, owner)?;
    let local_blockers = solver.derive_local_gap_blockers(owner)?;
    let blockers = solver.derive_conditional_blockers(
        &[&local_blockers, &glob_blockers, &foreign_blockers],
        owner,
    )?;
    let explicit = solver.derive_final_explicit_names(&explicit_seeds, &blockers, owner)?;
    let name_blockers = solver.derive_name_coverage_blockers(&explicit, &blockers, owner)?;
    let owners = solver.derive_authority_owner_keys(owner)?;
    let hops = solver.derive_provenance_hops(&routes, owner)?;
    let provenance = solver.derive_provenance_rows(&hops, owner)?;
    let alternatives = solver.derive_authority_alternatives(&provenance, owner)?;
    let alternative_witnesses = solver.derive_alternative_witnesses(cfg, &provenance, owner)?;
    let placed_witnesses = solver.place_alternative_witnesses(&alternative_witnesses, owner)?;
    // The authority index is complete and its two last consumers have run.
    // Any future attempt to read these retired relations is a programming error.
    solver.arena.release_isolated_input("main.resolution_paths");
    solver
        .arena
        .release_isolated_input("main.resolution_node_catalog");

    drop(stage);
    let stage = crate::profiling::scope("rust_inmem.spool_products");
    output::spool_authority_owners(solver, &owners, &blockers, spool, owner)?;
    output::spool_authority_names(solver, &owners, &name_blockers, spool, owner)?;
    output::spool_authority_alternatives(
        conn,
        solver,
        &owners,
        &placed_witnesses,
        &alternatives,
        spool,
        owner,
    )?;
    output::spool_authority_blockers(solver, &owners, &blockers, spool, owner)?;
    output::spool_inventory_decisions(solver, &blockers, spool, owner)?;
    spool_binding_name_coverage(spool)?;

    output::spool_exact_exports(solver, spool, owner)?;
    output::spool_reexports(solver, spool)?;
    output::spool_glob_reexports(solver, &routes, spool, owner)?;
    let imports = solver.derive_import_rows(&core, owner)?;
    output::spool_imports(solver, &imports, spool)?;
    output::spool_glob_imports(solver.arena, &routes, spool, owner, &cancellation)?;
    output::spool_macro_items(solver, spool)?;
    output::spool_decided_item_macros(solver, spool)?;
    output::spool_enum_containers(solver, spool, owner)?;
    output::spool_binding_provenance(solver, &provenance, spool)?;
    output::spool_resolved_impls(solver, &impls, spool, owner)?;
    output::spool_unresolved_inherent_impls(solver, &impls, spool, owner)?;
    let impl_gaps = output::spool_unresolved_trait_impls(
        solver, &impls, &routes, &core, &blockers, &explicit, spool, owner,
    )?;
    let root = (
        solver
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust worker has no crate identity"))?,
        solver.known.crate_,
    );
    let reachable =
        super::public_surface::proven_reachability(surface.graph(), root, owner, &cancellation)?;
    output::spool_surface_reachability(solver.arena, &reachable, spool)?;

    let surface_gaps = output::collect_surface_gaps(surface.graph(), owner, &cancellation)?;
    output::spool_surface_gap_evidence(
        solver.arena,
        surface.graph(),
        &surface_gaps,
        spool,
        owner,
        &cancellation,
    )?;
    output::spool_impl_gap_evidence(solver.arena, &impl_gaps, spool, owner, &cancellation)?;
    let conflicts =
        super::routes_and_imports::collect_import_conflict_gaps(&imports, owner, &cancellation)?;
    output::spool_import_conflict_gap_evidence(
        solver.arena,
        &conflicts,
        spool,
        owner,
        &cancellation,
    )?;

    drop(stage);
    let stage = crate::profiling::scope("rust_inmem.collect_gaps");
    let mut gaps = GapAggregator::new(owner, &cancellation);
    // Inventory decisions have consumed the source links. Move each detail
    // into grouping so its rendered input does not remain live throughout
    // collection.
    let gap_count = solver.state.gaps.len();
    for (index, gap) in solver.state.gaps.iter_mut().enumerate() {
        let kind = gap
            .gap_kind
            .map(|id| solver.arena.string(id))
            .ok_or_else(|| StoreError::corrupt("Rust gap has no kind"))?;
        let detail = gap.detail.take();
        gaps.push(
            kind,
            gap.subject.map(|id| solver.arena.string(id)),
            detail.as_deref(),
            gap.inventory_extra != 0,
            blob_identity,
        )?;
        drop(detail);
        if (index + 1).is_multiple_of(super::stage1::GAP_DETAIL_CHUNK) || index + 1 == gap_count {
            drop(solver.gap_detail_budgets[index / super::stage1::GAP_DETAIL_CHUNK].take());
        }
    }
    let unresolved =
        super::routes_and_imports::collect_import_gaps(solver, &routes, &imports, owner)?;
    for gap in unresolved.rows() {
        let mut row_budget = super::arena::ArenaBudget::new(owner);
        let bytes = solver.arena.string(gap.module).len()
            + gap.bound_name.map_or(0, |id| solver.arena.string(id).len())
            + gap
                .imported_name
                .map_or(0, |id| solver.arena.string(id).len())
            + gap.target.map_or(0, |(name, module)| {
                solver.arena.string(name).len() + solver.arena.string(module).len()
            });
        row_budget.ensure(bytes.saturating_mul(8).saturating_add(512));
        let rendered = output::render_gap(solver.arena, None, output::TypedGap::Import(gap))?;
        gaps.push(
            rendered.kind,
            rendered.subject.as_deref(),
            Some(&rendered.detail),
            false,
            blob_identity,
        )?;
    }
    for family in [
        "probe_surface_gap_evidence",
        "probe_impl_gap_evidence",
        "inmem_import_conflict_gaps",
    ] {
        aggregate_family(spool, family, &mut gaps, blob_identity)?;
    }

    drop(stage);
    let _stage = crate::profiling::scope("rust_inmem.hash_products");
    let mut digest = Sha256::new();
    binding_authority::hash_authority(&mut digest, spool)?;
    output::hash_public_exports(solver, spool, &mut digest, owner)?;
    output::hash_reexports(spool, &mut digest)?;
    output::hash_glob_reexports(spool, &mut digest)?;
    output::hash_macro_items(spool, &mut digest)?;
    output::hash_surface_graph(solver.arena, surface.graph(), spool, &mut digest)?;
    output::hash_binding_provenance(solver, &provenance, spool, &mut digest, owner)?;
    gaps.finish()?.spool(spool, &mut digest)?;
    Ok(digest.finalize().into())
}

fn aggregate_family(
    spool: &OwnedRows,
    family: &'static str,
    gaps: &mut GapAggregator,
    blob_identity: &impl Fn(i64) -> Option<BlobIdentity>,
) -> Result<()> {
    if spool.has_family(family) {
        spool.with_connection(|conn| {
            let sql = OwnedRows::sql(&format!(
                "SELECT gap_kind,subject,detail FROM {} ORDER BY row_ordinal",
                OwnedRows::table(family)
            ));
            let mut statement = conn.prepare_cached(&sql)?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let subject: Option<String> = row.get(1)?;
                let detail: Option<String> = row.get(2)?;
                gaps.push(
                    &kind,
                    subject.as_deref(),
                    detail.as_deref(),
                    false,
                    blob_identity,
                )?;
            }
            Ok(())
        })?;
    }
    spool.drop_family(family)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
    use crate::analyzer::store::rust_inmem_solver::{
        arena::ArenaBudget,
        input::{ForeignContainerReader, ForeignSelection, LoaderRequest},
        loader,
        stage1::{CapturedRead, ForeignBridge},
        state::KnownStrings,
    };

    struct NoForeignReads;
    impl ForeignBridge for NoForeignReads {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(&mut self, _: Reader, _: &[LookupKey]) -> Result<CapturedRead> {
            panic!("an empty crate cannot read a foreign summary")
        }
        fn promote(&mut self, _: [u8; 32]) -> Result<()> {
            unreachable!()
        }
        fn cancellation(&self) -> crate::CancellationToken {
            crate::CancellationToken::default()
        }
    }

    impl ForeignContainerReader for NoForeignReads {
        fn visit_crate_name(
            &mut self,
            _: &ForeignSelection,
            _: &mut dyn FnMut(&str) -> Result<()>,
        ) -> Result<()> {
            panic!("an empty crate cannot read a foreign summary")
        }
        fn visit_containers(
            &mut self,
            _: &ForeignSelection,
            _: &mut dyn FnMut(&str) -> Result<()>,
        ) -> Result<()> {
            panic!("an empty crate cannot read a foreign summary")
        }
    }

    #[test]
    fn empty_worker_collects_a_sealable_product_without_foreign_reads() {
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 0,
        };
        let atoms = std::collections::BTreeSet::new();
        let request = LoaderRequest {
            crate_key: [1; 32],
            profile: ("test", "lib"),
            cfg_atoms: &atoms,
            _edition: "2021",
            members: &[],
            placement_gaps: &[],
            gates: &[],
            dependencies: &[],
            foreign: &[],
            speculative_keys: &[],
            _snapshot: &snapshot,
        };
        let mut bridge = NoForeignReads;
        let mut loaded = loader::load_attempt(
            &conn,
            &request,
            None,
            &owner,
            &crate::CancellationToken::default(),
            &mut bridge,
        )
        .unwrap();
        let known = KnownStrings::intern(&mut loaded.arena);
        let mut solver = Solver::new(
            &mut loaded.arena,
            known,
            ArenaBudget::new(&owner),
            &mut bridge,
        );
        solver.run("2021", "[]", &owner).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let budget = crate::analyzer::store::cache_budget::StoreCacheBudget::new(&owner);
        let spool = OwnedRows::create_in(
            directory.path(),
            &budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let digest = collect(&conn, &mut solver, &spool, "[]", &owner, &|_| None).unwrap();
        assert_ne!(digest, [0; 32]);
        assert_eq!(spool.family_rows("gaps"), 0);
        assert_eq!(spool.family_rows("exports"), 0);
        spool.seal().unwrap();
        drop(spool);

        let kind = solver.arena.intern_str("test_fixture_gap");
        for index in 0..=super::super::stage1::GAP_DETAIL_CHUNK {
            solver.push_gap(super::super::state::GapRow {
                gap_kind: Some(kind),
                subject: Some(solver.known.crate_),
                detail: Some(format!(r#"{{"reason":"lease","n":{index}}}"#)),
                inventory_owner_module: None,
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources: Vec::new(),
            });
        }
        assert_eq!(solver.gap_detail_budgets.len(), 2);
        assert!(solver.gap_detail_budgets.iter().all(Option::is_some));
        let second = OwnedRows::create_in(
            directory.path(),
            &budget,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        collect(&conn, &mut solver, &second, "[]", &owner, &|_| None).unwrap();
        assert_eq!(second.family_rows("gaps"), 1);
        assert!(solver.state.gaps.iter().all(|gap| gap.detail.is_none()));
        assert!(solver.gap_detail_budgets.iter().all(Option::is_none));
        second.seal().unwrap();
    }
}
