//! Point reads of resolver-placed Rust impl members, shared by both child APIs.
use super::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
};
use super::rust_unit_summaries::RustSummaryCurrentness;
use super::*;

/// `{subjects}` and `{impls}` are shared by the children
/// statement, its incompleteness statement and its owner statement.
fn render(template: &str) -> String {
    template
        .replace(
            "{subjects}",
            include_str!("rust_impl_children_subjects.sql"),
        )
        .replace("{impls}", include_str!("rust_impl_children_impls.sql"))
}

#[doc(hidden)]
pub fn sql() -> &'static str {
    static SQL: LazyLock<String> = LazyLock::new(|| {
        render(include_str!("rust_impl_children.sql"))
            .replace(
                "{projection}",
                &format!("keys.blob_oid, {}", candidate_unit_projection_sql("child")),
            )
            .replace("{complete}", PARSED_BLOB_COMPLETE_CONDITION)
    });
    &SQL
}

/// Whether an impl that would give the owner children cannot be attributed to it.
/// Takes the first nine parameters of [`sql`].
#[doc(hidden)]
pub fn gaps_sql() -> &'static str {
    static SQL: LazyLock<String> =
        LazyLock::new(|| render(include_str!("rust_impl_children_gaps.sql")));
    &SQL
}

/// One hydrated impl child row with the crate/module that certified its impl.
#[doc(hidden)]
pub struct RustImplChildRow {
    pub candidate: HydratedMountedCandidatePrimaryRangeRow,
    pub impl_crate_key: [u8; 32],
    pub impl_owner_module_path: Option<String>,
}

pub use brokk_bifrost_store_api::rust_crates::RustFilePlacements;

/// The subject and contributing impl publications, for admission by
/// currentness. Takes the first nine parameters of [`sql`].
#[doc(hidden)]
pub fn owners_sql() -> &'static str {
    static SQL: LazyLock<String> =
        LazyLock::new(|| render(include_str!("rust_impl_children_owners.sql")));
    &SQL
}

/// The enclosing inline module names (outermost to innermost) inside the
/// asked declaration's selected blob, used to extend a placed file's mount
/// container into the declaration's canonical module path (#15424).
/// Takes the first ten parameters of [`owners_sql`] (`?1..?10`).
#[doc(hidden)]
pub fn owner_scope_sql() -> &'static str {
    "WITH RECURSIVE target AS (
 SELECT asked.id AS blob_id, decl.start_byte, decl.end_byte
 FROM blobs AS asked
 CROSS JOIN code_units AS owner ON owner.blob_id=asked.id
 CROSS JOIN source_declaration_units AS source
   ON source.blob_id=owner.blob_id AND source.unit_key=owner.unit_key
 CROSS JOIN source_declarations AS decl
   ON decl.blob_id=source.blob_id AND decl.declaration_id=source.declaration_id
 CROSS JOIN resolution_unit_summary_members AS member
   INDEXED BY resolution_unit_summary_members_path
   ON member.rel_path=?2
 CROSS JOIN temp.selected_unit_member_blobs AS attachment
   ON attachment.summary_id=member.summary_id
  AND attachment.member_ordinal=member.member_ordinal
  AND attachment.blob_id=asked.id
 CROSS JOIN selected_rust_unit_summaries AS selected
   ON selected.summary_id=member.summary_id
  AND selected.unit_key=?10
 WHERE asked.blob_oid=?1 AND asked.lang='rust'
   AND owner.kind=?3 AND owner.signature IS ?4 AND owner.synthetic=?5
   AND owner.fq_anchor_kind IS ?6 AND owner.fq_anchor_pop IS ?7
   AND owner.fq_package_tail_segments=?8 AND owner.exact_fqn_tail=?9
 LIMIT 1
),
enclosing(blob_id, ordinal, parent_ordinal, module_name, depth) AS (
 SELECT target.blob_id, scope.ordinal, scope.parent_ordinal,
        COALESCE(decl_mod.module_name, ''), 0
 FROM target
 CROSS JOIN source_rust_module_scopes AS scope
   ON scope.blob_id=target.blob_id
  AND scope.ordinal=COALESCE((
   SELECT inner_scope.ordinal
   FROM source_rust_module_scopes AS inner_scope
   CROSS JOIN source_rust_module_declarations AS module
     ON module.blob_id=inner_scope.blob_id
    AND module.declaration_id=inner_scope.declaration_id
   WHERE inner_scope.blob_id=target.blob_id
     AND module.body_start_byte IS NOT NULL
     AND target.start_byte>=module.body_start_byte
     AND target.end_byte<=module.body_end_byte
   ORDER BY module.body_start_byte DESC, module.body_end_byte ASC, inner_scope.ordinal DESC
   LIMIT 1
  ), 0)
 LEFT JOIN source_rust_module_declarations AS decl_mod
   ON decl_mod.blob_id=scope.blob_id
  AND decl_mod.declaration_id=scope.declaration_id
 UNION ALL
 SELECT parent.blob_id, parent.ordinal, parent.parent_ordinal,
        COALESCE(parent_mod.module_name, ''), enclosing.depth+1
 FROM enclosing
 CROSS JOIN source_rust_module_scopes AS parent
   ON parent.blob_id=enclosing.blob_id
  AND parent.ordinal=enclosing.parent_ordinal
 LEFT JOIN source_rust_module_declarations AS parent_mod
   ON parent_mod.blob_id=parent.blob_id
  AND parent_mod.declaration_id=parent.declaration_id
 WHERE enclosing.parent_ordinal IS NOT NULL
)
SELECT module_name
FROM enclosing
WHERE ordinal>0 AND length(module_name)>0
ORDER BY depth DESC"
}

/// One publication evaluated by the currentness path: whether it names the
/// asked declaration, and whether its unit was Current with its digest.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImplChildOwnerAdmission {
    pub is_subject: bool,
    pub admitted: bool,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static OWNER_ADMISSIONS: std::cell::RefCell<Vec<ImplChildOwnerAdmission>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The owners this thread's impl-child reads admitted or withheld by
/// currentness since the last call, in evaluation order.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_impl_child_owner_admissions_for_test() -> Vec<ImplChildOwnerAdmission> {
    OWNER_ADMISSIONS.with(|admissions| std::mem::take(&mut *admissions.borrow_mut()))
}

#[cfg(any(test, feature = "test-support"))]
type AfterSelectionHook = Box<dyn FnMut(&AnalyzerStore)>;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static AFTER_SELECTION: std::cell::RefCell<Option<AfterSelectionHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, after the next impl-child lookup fills
/// its retained selection and before it opens its read transaction.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn after_impl_child_selection_for_test(hook: impl FnMut(&AnalyzerStore) + 'static) {
    AFTER_SELECTION.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

type ImplChildSubject<'a> = (
    String,
    String,
    i64,
    Option<&'a str>,
    i64,
    Option<&'static str>,
    Option<i64>,
    i64,
    String,
);

fn read_impl_children(
    conn: &rusqlite::Connection,
    subject: &ImplChildSubject<'_>,
    owner_unit_key: Option<&[u8]>,
    owner_module_path: Option<&str>,
    admitted: &str,
    limit: usize,
) -> Result<Vec<RustImplChildRow>> {
    let mut statement = conn.prepare_cached(sql())?;
    let raw_rows = statement
        .query_map(
            params![
                subject.0,
                subject.1,
                subject.2,
                subject.3,
                subject.4,
                subject.5,
                subject.6,
                subject.7,
                subject.8,
                owner_unit_key,
                owner_module_path,
                admitted,
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
            |row| {
                Ok((
                    MountedCandidatePrimaryRangeRow {
                        candidate: candidate_row_from_row(row)?,
                        rel_path: row.get(20)?,
                        primary_range: primary_range_from_row(row, 21)?,
                    },
                    row.get::<_, Vec<u8>>(25)?,
                    row.get::<_, Option<String>>(26)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);
    let mut candidate_rows = Vec::with_capacity(raw_rows.len());
    let mut row_context = Vec::with_capacity(raw_rows.len());
    for (candidate, crate_key_bytes, impl_owner_module_path) in raw_rows {
        let impl_crate_key = <[u8; 32]>::try_from(crate_key_bytes.as_slice()).map_err(|_| {
            StoreError::corrupt(format!(
                "rust_impl_children crate key had {} bytes, expected 32",
                crate_key_bytes.len()
            ))
        })?;
        candidate_rows.push(candidate);
        row_context.push((impl_crate_key, impl_owner_module_path));
    }
    let hydrated = hydrate_candidate_rows(conn, candidate_rows, None)?
        .expect("uncancelled impl children hydrate");
    Ok(hydrated
        .into_iter()
        .zip(row_context)
        .map(
            |(candidate, (impl_crate_key, impl_owner_module_path))| RustImplChildRow {
                candidate,
                impl_crate_key,
                impl_owner_module_path,
            },
        )
        .collect())
}

fn resolve_placed_owner_module_path(
    conn: &rusqlite::Connection,
    subject: &ImplChildSubject<'_>,
    owner_unit_key: &[u8; 32],
    container: &str,
) -> Result<String> {
    let mut statement = conn.prepare_cached(owner_scope_sql())?;
    let segments = statement
        .query_map(
            params![
                subject.0,
                subject.1,
                subject.2,
                subject.3,
                subject.4,
                subject.5,
                subject.6,
                subject.7,
                subject.8,
                owner_unit_key.as_slice(),
            ],
            |row| row.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut module_path = container.to_owned();
    for segment in segments {
        module_path.push_str("::");
        module_path.push_str(&segment);
    }
    Ok(module_path)
}

fn read_impl_child_gaps(
    conn: &rusqlite::Connection,
    subject: &ImplChildSubject<'_>,
    owner_unit_key: Option<&[u8]>,
    owner_module_path: Option<&str>,
) -> Result<bool> {
    Ok(conn.prepare_cached(gaps_sql())?.query_row(
        params![
            subject.0,
            subject.1,
            subject.2,
            subject.3,
            subject.4,
            subject.5,
            subject.6,
            subject.7,
            subject.8,
            owner_unit_key,
            owner_module_path,
        ],
        |row| row.get(0),
    )?)
}

/// The candidate rows and whether more may exist that the selected summaries cannot attribute.
/// The `AnalyzerStoreRustGoApi::rust_impl_children` capability hydrates them into the storage-neutral `RustImplChildren`.
#[doc(hidden)]
pub struct RustImplChildCandidates {
    pub rows: Vec<RustImplChildRow>,
    pub placements_by_path: HashMap<String, Option<RustFilePlacements>>,
    pub placement_reads: Vec<crate::analyzer::semantic::read_ledger::ReadKey>,
    pub incomplete: bool,
}

impl AnalyzerStore {
    /// The result is scoped to one owner query; no workspace member map is kept.
    ///
    /// The asked declaration and each contributing impl must belong to units
    /// that are Current with their selected summary digest. A withheld impl
    /// makes the answer incomplete and does not take a place under `limit`.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    #[doc(hidden)]
    pub fn rust_impl_child_candidates<A: StoreLanguageAdapter + ?Sized>(
        &self,
        oid: Oid,
        generation: GenerationId,
        snapshots: &WorkspaceSnapshots,
        adapter: &A,
        owner: &CodeUnit,
        limit: usize,
    ) -> Result<RustImplChildCandidates> {
        let Some(fq) = prepare_unit_fq(adapter, owner, "")? else {
            return Ok(RustImplChildCandidates {
                rows: Vec::new(),
                placements_by_path: HashMap::default(),
                placement_reads: Vec::new(),
                incomplete: false,
            });
        };
        let owner_placement = owner
            .rust_placement_crate()
            .zip(owner.rust_placement_container());
        let subject: ImplChildSubject = (
            oid.to_string(),
            crate::path_utils::rel_path_string(owner.source()),
            code_unit_kind_to_i64(owner.kind()),
            owner.signature(),
            bool_to_i64(owner.is_synthetic()),
            fq.anchor_kind,
            fq.anchor_pop,
            fq.package_tail_segments,
            fq.exact_tail,
        );
        let withheld = RustImplChildCandidates {
            rows: Vec::new(),
            placements_by_path: HashMap::default(),
            placement_reads: Vec::new(),
            incomplete: true,
        };
        let snapshot = snapshots
            .get("rust")
            .expect("Rust children have a snapshot");
        // The child APIs carry no cancellation; this read cannot be cancelled.
        let cancel = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = self
            .open_selected_resolution_mount_inventory_with_content_mounts(
                &snapshot.workspace_id,
                snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[],
                &[],
                &cancel,
            )?
        else {
            return Ok(withheld);
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(mut hook) = AFTER_SELECTION.with(|slot| slot.borrow_mut().take()) {
            hook(self);
        }
        let _lease = selection.derivation_read()?;
        let conn = selection.connection();
        require_current_generation(conn, "rust", generation)?;
        // A reused selection was validated when it was lent, before this read
        // began; a reconcile since then leaves its unit tables behind.
        if super::rust_selection_epoch(conn, snapshots)?
            != selection.retained_rust_selection_epoch()
        {
            return Ok(withheld);
        }
        let owner_unit_key = owner_placement.as_ref().map(|(key, _)| key.as_slice());
        let resolved_owner_module_path = match owner_placement {
            Some((crate_key, container)) => Some(resolve_placed_owner_module_path(
                conn, &subject, &crate_key, container,
            )?),
            None => None,
        };
        let owner_module_path = resolved_owner_module_path.as_deref();
        let owners = conn
            .prepare_cached(owners_sql())?
            .query_map(
                params![
                    subject.0,
                    subject.1,
                    subject.2,
                    subject.3,
                    subject.4,
                    subject.5,
                    subject.6,
                    subject.7,
                    subject.8,
                    owner_unit_key,
                    owner_module_path
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, Option<[u8; 32]>>(1)?,
                        row.get::<_, Option<[u8; 32]>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut verdicts = HashMap::<i64, bool>::default();
        let mut admitted_impls = Vec::new();
        let mut subject_named = false;
        let mut nominal_missing_from_subjects = false;
        let mut subject_withheld = false;
        let mut impl_withheld = false;
        for (summary_id, unit_key, digest, role) in owners {
            if role == 2 {
                nominal_missing_from_subjects = true;
                continue;
            }
            let (Some(summary_id), Some(unit_key), Some(digest)) = (summary_id, unit_key, digest)
            else {
                return Ok(withheld);
            };
            let admitted = match verdicts.get(&summary_id) {
                Some(admitted) => *admitted,
                None => {
                    let admitted = matches!(
                        selection.rust_summary_currentness(&unit_key, &cancel)?,
                        RustSummaryCurrentness::Current {
                            summary_digest,
                        }
                            if summary_digest == digest
                    );
                    verdicts.insert(summary_id, admitted);
                    admitted
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            let is_subject = role == 1;
            #[cfg(any(test, feature = "test-support"))]
            OWNER_ADMISSIONS.with(|admissions| {
                admissions.borrow_mut().push(ImplChildOwnerAdmission {
                    is_subject,
                    admitted,
                })
            });
            match role {
                1 => {
                    subject_named = true;
                    subject_withheld |= !admitted;
                }
                0 => {
                    if admitted {
                        admitted_impls.push(summary_id);
                    } else {
                        impl_withheld = true;
                    }
                }
                _ => return Ok(withheld),
            }
        }
        if subject_withheld || nominal_missing_from_subjects {
            return Ok(withheld);
        }
        let roster_incomplete =
            super::rust_roster_state(conn, snapshot)? == super::RustRosterState::Unpublished;
        if !subject_named {
            return Ok(RustImplChildCandidates {
                rows: Vec::new(),
                placements_by_path: HashMap::default(),
                placement_reads: Vec::new(),
                incomplete: roster_incomplete || impl_withheld,
            });
        }
        let rows = if admitted_impls.is_empty() {
            Vec::new()
        } else {
            let admitted =
                serde_json::to_string(&admitted_impls).expect("summary ids serialize as JSON");
            read_impl_children(
                conn,
                &subject,
                owner_unit_key,
                owner_module_path,
                &admitted,
                limit,
            )?
        };
        let mut placements_by_path = HashMap::default();
        let mut placement_reads = Vec::new();
        let mut placement_incomplete = false;
        for row in &rows {
            let rel_path = &row.candidate.rel_path;
            if placements_by_path.contains_key(rel_path) {
                continue;
            }
            let path = std::path::Path::new(rel_path);
            let read = rust_crates::declaration_placements::placements_for_file(conn, path)?;
            let entry = match read {
                Some(rust_crates::declaration_placements::RustFilePlacementRead::Complete(
                    placements,
                )) => {
                    placement_reads.push(rust_crates::declaration_placements::placement_read_key(
                        path,
                        &placements,
                    ));
                    Some(placements)
                }
                Some(rust_crates::declaration_placements::RustFilePlacementRead::Gap) | None => {
                    placement_incomplete = true;
                    None
                }
            };
            placements_by_path.insert(rel_path.clone(), entry);
        }
        Ok(RustImplChildCandidates {
            rows,
            placements_by_path,
            placement_reads,
            incomplete: roster_incomplete
                || placement_incomplete
                || impl_withheld
                || read_impl_child_gaps(conn, &subject, owner_unit_key, owner_module_path)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;

    #[test]
    #[hardwon("#6394: cross-file child reads require subject seeks through selected summaries")]
    fn impl_child_plans_seek_every_subject_index_by_its_leading_columns() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, true)
            .unwrap();
        let queries = super::super::planner_statistics::pinned_plans::pinned_queries();
        let plan_of = |name: &str, state: PlannerStatisticsState| {
            let query = queries.iter().find(|query| query.name == name).unwrap();
            state.install(&conn);
            assert!(conn.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap());
            conn.prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(vec![
                        rusqlite::types::Value::Null;
                        query.params.len()
                    ]),
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        for state in PlannerStatisticsState::BOTH {
            // The impl rows are found by the declaration they name, through the
            // same leading columns the topology indexes had (the subject). No
            // topology row is read; admission is the selected publication.
            let plan = plan_of("rust_impl_children", state);
            for expected in [
                // trait impls: the subject's (unit, module, identity)
                "rust_resolution_unit_summary_trait_endpoints_surface_target (target_unit_key=? AND target_module_path=? AND target_identity_id=?",
                // inherent impls in the subject's unit: (summary, member, site)
                "rust_summary_inherent_surface_local_subject (summary_id=? AND subject_member_ordinal=? AND subject_site_surface_ordinal=?)",
                // inherent impls whose subject is another unit's name form
                "rust_summary_inherent_surface_subject (subject_unit_key=? AND subject_module_path=? AND subject_kind=? AND subject_namespace=? AND subject_name=? AND subject_origin=?",
            ] {
                assert!(
                    plan.iter().any(|step| step.contains(expected)),
                    "{state:?}: missing {expected}: {plan:?}"
                );
            }
            assert!(
                !plan.iter().any(|step| step.starts_with("SEARCH trait ") || step.starts_with("SCAN trait")),
                "{state:?}: child membership must not read the trait endpoint: {plan:?}"
            );
            // No impl table is probed for every unit of the workspace.
            for step in &plan {
                assert!(
                    !step.contains("AUTOMATIC")
                        && !step.contains("rust_crate_")
                        && !step.contains(" topology ")
                        && !step.contains(" reconciliation ")
                        && !(step.starts_with("SCAN")
                            && (step
                                .contains("rust_resolution_unit_summary_trait_endpoints_surface")
                                || step.contains(
                                    "rust_resolution_unit_summary_inherent_impls_surface"
                                ))),
                    "{state:?}: {step}: {plan:?}"
                );
            }
            // The owner statement seeks the same impl rows.
            let owners = plan_of("rust_impl_children_owners", state);
            for expected in [
                "rust_resolution_unit_summary_trait_endpoints_surface_target (target_unit_key=? AND target_module_path=? AND target_identity_id=?",
                "rust_summary_inherent_surface_local_subject (summary_id=? AND subject_member_ordinal=? AND subject_site_surface_ordinal=?)",
                "rust_summary_inherent_surface_subject (subject_unit_key=? AND subject_module_path=? AND subject_kind=? AND subject_namespace=? AND subject_name=? AND subject_origin=?",
            ] {
                assert!(
                    owners.iter().any(|step| step.contains(expected)),
                    "{state:?}: owners missing {expected}: {owners:?}"
                );
            }
            assert!(
                !owners.iter().any(|step| step.contains("AUTOMATIC")
                    || step.contains("rust_crate_")
                    || (step.starts_with("SCAN")
                        && step.contains("rust_resolution_unit_summary_"))),
                "{state:?}: {owners:?}"
            );
            // The incompleteness statement seeks the same rows; nothing scans a unit's table.
            let gaps = plan_of("rust_impl_children_gaps", state);
            for expected in [
                "SEARCH reach USING COVERING INDEX selected_rust_unit_closure_dependents (summary_id=?",
                "SEARCH impl_unit USING INDEX selected_rust_unit_summaries_key (unit_key=?",
                "SEARCH unresolved USING INDEX rust_resolution_unit_summary_trait_endpoints_surface_impl (summary_id=?",
                "SEARCH unresolved_inherent USING COVERING INDEX rust_summary_unresolved_inherent_surface_declaration (summary_id=?",
                "rust_resolution_unit_summary_trait_endpoints_surface_target (target_unit_key=? AND target_module_path=? AND target_identity_id=?",
                "rust_resolution_unit_summary_trait_endpoints_surface_unresolved (endpoint_role=? AND unresolved_spelling=?",
                "rust_summary_inherent_surface_subject (subject_unit_key=? AND subject_module_path=? AND subject_kind=? AND subject_namespace=? AND subject_name=? AND subject_origin=?",
            ] {
                assert!(
                    gaps.iter().any(|step| step.contains(expected)),
                    "{state:?}: gaps missing {expected}: {gaps:?}"
                );
            }
            assert!(
                !gaps.iter().any(|step| step.contains("AUTOMATIC")
                    || (step.starts_with("SCAN")
                        && (step.contains("rust_resolution_unit_summary_")
                            || step.starts_with("SCAN reach")
                            || step.starts_with("SCAN impl_unit")))),
                "{state:?}: {gaps:?}"
            );
            // The placed owner inline-module scope lookup seeks by blob/PK and never scans
            // module or declaration tables across the store (#15424).
            let owner_scope = plan_of("rust_impl_children_owner_scope", state);
            for expected in [
                "SEARCH scope USING PRIMARY KEY (blob_id=? AND ordinal=?)",
                "SEARCH parent USING PRIMARY KEY (blob_id=? AND ordinal=?)",
                "SEARCH inner_scope USING PRIMARY KEY (blob_id=?)",
                "SEARCH module USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
            ] {
                assert!(
                    owner_scope.iter().any(|step| step.contains(expected)),
                    "{state:?}: owner_scope missing {expected}: {owner_scope:?}"
                );
            }
            assert!(
                !owner_scope.iter().any(|step| step.contains("AUTOMATIC")
                    || step.contains("rust_crate_")
                    || (step.starts_with("SCAN")
                        && (step.contains("source_rust_module_")
                            || step.contains("source_declarations")))),
                "{state:?}: {owner_scope:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#6457: direct_children re-prepared its membership query on every call (7 us -> 6.7 ms warm)"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: inspects plans on the selected reader"
    )]
    fn impl_children_retain_plans_on_the_same_resolution_reader() {
        use rusqlite::{StatementStatus, types::Value};

        let temp = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&temp.path().join("cache.db")).unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "children-plan-test")
            .unwrap();
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = store
            .sync_workspace_snapshot_for_workspace(
                &workspace,
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let snapshots = WorkspaceSnapshots::from_iter([("rust".to_owned(), snapshot)]);
        for state in PlannerStatisticsState::BOTH {
            store.conn.execute(move |conn| state.install(conn));
            store.recycle_readers_for_new_statistics();
            let cancel = CancellationToken::new();
            let mut reader_id = None;
            for (run, subject) in ["First", "Second", "First", "Second"]
                .into_iter()
                .enumerate()
            {
                let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                    .open_selected_resolution_mount_inventory(
                        &workspace,
                        &snapshots,
                        &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                        &[],
                        &cancel,
                    )
                    .unwrap()
                else {
                    panic!("fixture must have a selected inventory");
                };
                let conn = selection.connection();
                assert!(conn.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap());
                // The SQLite connection survives moving its Rust pool guard.
                let id = unsafe { conn.handle() };
                if let Some(previous) = reader_id {
                    assert_eq!(previous, id, "{state:?}: the same pooled reader is reused");
                }
                reader_id = Some(id);
                let mut statement = conn.prepare_cached(sql()).unwrap();
                let mut parameters = vec![Value::Null; 13];
                parameters[1] = Value::Text(format!("src/{subject}.rs"));
                parameters[8] = Value::Text(subject.to_owned());
                parameters[11] = Value::Text("[]".to_owned());
                parameters[12] = Value::Integer(i64::MAX);
                let mut rows = statement
                    .query(rusqlite::params_from_iter(parameters))
                    .unwrap();
                assert!(rows.next().unwrap().is_none());
                drop(rows);
                assert_eq!(
                    statement.get_status(StatementStatus::Run),
                    i32::try_from(run + 1).unwrap()
                );
                assert_eq!(
                    statement.get_status(StatementStatus::RePrepare),
                    0,
                    "{state:?}: {subject}"
                );
                let mut scope_stmt = conn.prepare_cached(owner_scope_sql()).unwrap();
                let mut scope_params = vec![Value::Null; 10];
                scope_params[1] = Value::Text(format!("src/{subject}.rs"));
                scope_params[8] = Value::Text(subject.to_owned());
                let mut scope_rows = scope_stmt
                    .query(rusqlite::params_from_iter(scope_params))
                    .unwrap();
                assert!(scope_rows.next().unwrap().is_none());
                drop(scope_rows);
                assert_eq!(
                    scope_stmt.get_status(StatementStatus::Run),
                    i32::try_from(run + 1).unwrap()
                );
                assert_eq!(
                    scope_stmt.get_status(StatementStatus::RePrepare),
                    0,
                    "{state:?}: owner_scope {subject}"
                );
            }
        }
    }
}
