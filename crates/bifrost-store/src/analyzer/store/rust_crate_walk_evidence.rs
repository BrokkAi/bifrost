//! The portable walk evidence of one attempt, built from its own selected
//! reads before export: the final walk pass, the attempt's source fact
//! publication reads and selected paths, and one read each for the surface
//! ordinals and the blob OIDs the evidence names.
use super::*;
use crate::analyzer::store::rust_unit_summaries::walk_receipt::{
    DependencyEvidence, DroppedEdgeEvidence, OccurrenceEvidence, QuestionEvidence, ScopeEvidence,
    ScopeKey, WalkEvidence, WalkEvidenceRefusal, WalkRowEvidence,
};
use brokk_bifrost_rust::cargo_routes::{
    is_rust_listing_path, rust_case_fold_key, rust_omission_path_key,
};

// Rust surface spaces (see `RUST_RELATIONS`).
const DECLARATION_SPACE: i64 = 2;
const OCCURRENCE_SPACE: i64 = 3;
const MODULE_SCOPE_SPACE: i64 = 7;

/// The most path-question result rows one receipt records.
const QUESTION_RESULT_LIMIT: usize = 1 << 16;

/// The most enum scopes one receipt records.
pub(in crate::analyzer::store) const ENUM_SCOPE_LIMIT: usize = 1 << 16;

pub(in crate::analyzer::store) fn surface_ordinals_sql() -> String {
    let current = crate::analyzer::store::surface_relations::current_surface_sql("sets", "blob");
    format!(
        "WITH admitted AS MATERIALIZED (
       SELECT blob.id AS blob_id,entry.value->1 AS coordinates,sets.set_id
       FROM json_each(?1) AS entry
       CROSS JOIN main.blobs AS blob ON blob.id=entry.value->>0
       CROSS JOIN main.surface_sets AS sets ON sets.blob_id=blob.id AND sets.list_digest=?2 AND {current}
     )
     SELECT admitted.blob_id,coordinate.value->>0,coordinate.value->>1,ids.surface_ordinal
     FROM admitted
     CROSS JOIN json_each(admitted.coordinates) AS coordinate
     CROSS JOIN main.surface_ids AS ids ON ids.set_id=admitted.set_id
      AND ids.id_space=coordinate.value->>0 AND ids.dense_id=coordinate.value->>1"
    )
}

const BLOB_OIDS_SQL: &str =
    "SELECT id,blob_oid FROM main.blobs WHERE id IN (SELECT value FROM json_each(?1))";

fn site_kind_rank(kind: &str) -> u8 {
    match kind {
        "root" => 0,
        "module_declaration" => 1,
        "include_invocation" => 2,
        _ => unreachable!("walk site kind {kind}"),
    }
}

fn path_role(placement: &str) -> &'static str {
    if placement == "include" {
        "include"
    } else {
        "declared"
    }
}

/// The selected path answer for one question, from the attempt's selected
/// paths and its listing certificate.
struct QuestionAnswers<'a> {
    selected: &'a declared_inputs::SelectedDeclarations<'a>,
    listing_failures: Option<&'a [(String, String)]>,
    /// `listing_certifies` by path. Repeated `include!`s ask the same
    /// candidate under many placements; each failure scan runs once.
    certified: std::cell::RefCell<HashMap<String, bool>>,
}

impl QuestionAnswers<'_> {
    /// The listing enumerates every file that could share `path`'s case
    /// fold: `path` is a Rust listing path, and the listing certificate covers
    /// it with no failure other than a directory symlink omission and no
    /// omitted directory above it. Only then does the selection prove the
    /// path absent, or a fold bucket complete.
    fn listing_certifies(&self, path: &str) -> bool {
        let Some(failures) = self.listing_failures else {
            return false;
        };
        if let Some(certified) = self.certified.borrow().get(path) {
            return *certified;
        }
        let key = PathBuf::from(rust_omission_path_key(path));
        let certified = is_rust_listing_path(Path::new(path))
            && failures.iter().all(|(prefix, reason)| {
                reason == "omission: SymlinkToDirectory"
                    && !key.starts_with(rust_omission_path_key(prefix))
            });
        self.certified
            .borrow_mut()
            .insert(path.to_owned(), certified);
        certified
    }

    fn exact(&self, path: &str) -> (&'static str, Vec<String>) {
        let selected = self
            .selected
            .folded_bucket(&rust_case_fold_key(path))
            .iter()
            .any(|(selected, _)| *selected == path);
        let classification = if selected {
            "covered"
        } else if self.listing_certifies(path) {
            "absent"
        } else {
            "unavailable"
        };
        (classification, Vec::new())
    }

    /// A fold question records its complete bucket, so a selected match
    /// answers it only where the listing proves no other variant of the
    /// queried path exists.
    fn fold(&self, path: &str) -> (&'static str, Vec<String>) {
        let bucket = self.selected.folded_bucket(&rust_case_fold_key(path));
        if !bucket.is_empty() && self.listing_certifies(path) {
            let mut results: Vec<String> =
                bucket.iter().map(|(path, _)| (*path).to_owned()).collect();
            results.sort();
            ("covered", results)
        } else if bucket.is_empty() && self.listing_certifies(path) {
            ("absent", Vec::new())
        } else {
            ("unavailable", Vec::new())
        }
    }
}

/// The refusals the attempt's own walk and compile context show without a
/// read: an unknown build, or an `include!` edge without its invocation.
fn walk_refusal(item: &PreparedCrate, walk: &PreparedModuleWalk) -> Option<WalkEvidenceRefusal> {
    if item.target.compile == RustCompileContext::Unavailable {
        return Some(WalkEvidenceRefusal::CompileContextUnavailable);
    }
    let Some(occurrences) = &walk.occurrences else {
        return Some(WalkEvidenceRefusal::OccurrenceLimit);
    };
    occurrences
        .iter()
        .any(|occurrence| {
            walk.rows[occurrence.walk_row].placement == "include" && occurrence.site.is_none()
        })
        .then_some(WalkEvidenceRefusal::NullInvocationOccurrence)
}

/// Build the evidence, or name why this attempt cannot record any.
#[allow(clippy::too_many_arguments)]
pub(super) fn walk_evidence(
    conn: &Connection,
    item: &PreparedCrate,
    walk: &PreparedModuleWalk,
    dependency_availability: &[Option<super::DirectDependencyAvailability>],
    broad_target_complete: bool,
    publications: &BTreeMap<i64, Option<String>>,
    selected: &declared_inputs::SelectedDeclarations<'_>,
    listing_failures: Option<&[(String, String)]>,
    naming_probes: &[(String, Vec<String>)],
) -> Result<std::result::Result<WalkEvidence, WalkEvidenceRefusal>> {
    if let Some(refusal) = walk_refusal(item, walk) {
        return Ok(Err(refusal));
    }
    let (compile_role, target_triple) = match &item.target.compile {
        RustCompileContext::Host => ("host", None),
        RustCompileContext::Target(triple) => ("target", triple.clone()),
        RustCompileContext::Unavailable => unreachable!("an unknown build refuses above"),
    };
    let PreparedModuleWalk {
        rows, occurrences, ..
    } = walk;
    let occurrences = occurrences
        .as_ref()
        .expect("a walk without its occurrences refuses above");

    // Every dense coordinate the evidence names, read in one statement.
    let site_coordinate = |occurrence: &WalkOccurrence| {
        let parent = occurrence.parent?;
        let blob = rows[occurrences[parent].walk_row]
            .blob
            .expect("a declaring occurrence has a blob");
        let space = if rows[occurrence.walk_row].placement == "include" {
            OCCURRENCE_SPACE
        } else {
            DECLARATION_SPACE
        };
        Some((
            blob,
            space,
            occurrence.site.expect("a declared occurrence has a site"),
        ))
    };
    let scope_coordinate =
        |row: &WalkRow| row.blob.map(|blob| (blob, MODULE_SCOPE_SPACE, row.scope));
    let coordinates: BTreeSet<(i64, i64, i64)> = occurrences
        .iter()
        .filter_map(site_coordinate)
        .chain(rows.iter().filter_map(scope_coordinate))
        .collect();
    let coordinate_count = coordinates.len();
    let mut ordinals = HashMap::with_capacity(coordinate_count);
    // Group first so the materialized admission evaluates once per blob, not
    // once for each dense coordinate in that blob.
    let mut by_blob = BTreeMap::<i64, Vec<(i64, i64)>>::new();
    for (blob, space, dense) in coordinates {
        by_blob.entry(blob).or_default().push((space, dense));
    }
    let encoded = serde_json::to_string(&by_blob.into_iter().collect::<Vec<_>>())
        .expect("coordinates serialize");
    let sql = surface_ordinals_sql();
    let mut statement = conn.prepare_cached(&sql)?;
    let mut mapped = statement.query(params![
        encoded,
        crate::analyzer::store::surface_relations::surface_list_digest("rust").as_slice()
    ])?;
    while let Some(row) = mapped.next()? {
        ordinals.insert(
            (row.get(0)?, row.get(1)?, row.get(2)?),
            row.get::<_, i64>(3)?,
        );
    }
    // Every coordinate must resolve in its own blob's surface, and each
    // resolved ordinal must map back to that one dense coordinate. The
    // surface keys make the second hold; a reader relies on both.
    let mut reverse = HashSet::with_capacity(ordinals.len());
    if ordinals.len() != coordinate_count
        || !ordinals
            .iter()
            .all(|((blob, space, _), ordinal)| reverse.insert((*blob, *space, *ordinal)))
    {
        return Ok(Err(WalkEvidenceRefusal::MissingSurfaceMapping));
    }

    let blobs: BTreeSet<i64> = rows
        .iter()
        .flat_map(|row| row.blob.into_iter().chain(row.mount_blob))
        .collect();
    let oids: HashMap<i64, String> = conn
        .prepare_cached(BLOB_OIDS_SQL)?
        .query_map(
            [serde_json::to_string(&blobs).expect("blob IDs serialize")],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let oid = |blob: i64| -> Result<String> {
        oids.get(&blob)
            .cloned()
            .ok_or_else(|| StoreError::corrupt(format!("walk blob {blob} has no blob row")))
    };

    let mut multiplicity = vec![0_i64; rows.len()];
    for occurrence in occurrences {
        multiplicity[occurrence.walk_row] += 1;
    }
    let mut walk_rows = Vec::with_capacity(rows.len());
    for (row, multiplicity) in rows.iter().zip(multiplicity) {
        let (source_oid, attachment) = match (row.blob, &row.path) {
            (Some(blob), _) => (
                Some(oid(blob)?),
                match publications
                    .get(&blob)
                    .expect("every walk blob has an attempt publication read")
                    .as_deref()
                {
                    None => "no_manifest",
                    Some("building") => "building",
                    Some("complete") => "complete",
                    Some(state) => unreachable!("source fact publication state {state}"),
                },
            ),
            (None, Some(path)) => {
                let selected_oid = selected
                    .folded_bucket(&rust_case_fold_key(path))
                    .iter()
                    .find(|(selected, _)| selected == path)
                    .map(|(_, oid)| (*oid).to_owned())
                    .expect("a walk path is a selected path");
                (Some(selected_oid), "no_blob")
            }
            (None, None) => (None, "unplaced"),
        };
        assert!(
            row.placement == "inline" || row.scope == 0,
            "only an inline module names a scope inside its file: {row:?}"
        );
        walk_rows.push(WalkRowEvidence {
            module_path: row.module_path.clone(),
            rel_path: row.path.clone(),
            parent_module_path: row.parent_path.clone(),
            placement: row.placement.clone(),
            activation: row.activation,
            frontier: row.frontier,
            depth_capped: row.depth_capped,
            scope_surface_ordinal: (row.placement == "inline")
                .then(|| ordinals[&scope_coordinate(row).expect("an inline module has a blob")]),
            source_oid,
            parse_variant: row.blob.map(|_| Vec::new()),
            attachment,
            mount_oid: row.mount_blob.map(oid).transpose()?,
            mount_start: row.mount_start,
            multiplicity,
        });
    }

    // Placement ordinals: parents before children, then by declaring site and
    // path, all portable. One depth at a time, so each parent's ordinal is
    // known when its children are ordered.
    let site_kind = |occurrence: &WalkOccurrence| match (
        occurrence.parent,
        rows[occurrence.walk_row].placement.as_str(),
    ) {
        (None, _) => "root",
        (Some(_), "include") => "include_invocation",
        (Some(_), _) => "module_declaration",
    };
    let site_ordinal = |occurrence: &WalkOccurrence| {
        site_coordinate(occurrence).map(|coordinate| ordinals[&coordinate])
    };
    let mut placement: Vec<Option<i64>> = vec![None; occurrences.len()];
    let mut by_depth: Vec<usize> = (0..occurrences.len()).collect();
    by_depth.sort_by_key(|index| occurrences[*index].depth);
    let mut next = 0_i64;
    for level in
        by_depth.chunk_by(|left, right| occurrences[*left].depth == occurrences[*right].depth)
    {
        let key = |index: &usize| {
            let occurrence = &occurrences[*index];
            (
                occurrence
                    .parent
                    .map(|parent| placement[parent].expect("a parent is ordered first")),
                site_kind_rank(site_kind(occurrence)),
                site_ordinal(occurrence),
                rows[occurrence.walk_row].path.as_deref(),
            )
        };
        let mut level = level.to_vec();
        level.sort_by(|left, right| key(left).cmp(&key(right)));
        for pair in level.windows(2) {
            assert!(
                key(&pair[0]) != key(&pair[1]),
                "two walk occurrences share a portable site: {:?} {:?}",
                occurrences[pair[0]],
                occurrences[pair[1]]
            );
        }
        for index in level {
            placement[index] = Some(next);
            next += 1;
        }
    }
    let placement: Vec<i64> = placement
        .into_iter()
        .map(|ordinal| ordinal.expect("every occurrence is ordered"))
        .collect();
    let mut order: Vec<usize> = (0..occurrences.len()).collect();
    order.sort_by_key(|index| placement[*index]);

    let mut occurrence_rows: Vec<OccurrenceEvidence> = Vec::with_capacity(occurrences.len());
    let mut module_scopes = Vec::new();
    for &index in &order {
        let occurrence = &occurrences[index];
        let row = &rows[occurrence.walk_row];
        let declaring = occurrence
            .parent
            .map(|parent| &rows[occurrences[parent].walk_row]);
        occurrence_rows.push(OccurrenceEvidence {
            walk_ordinal: i64::try_from(occurrence.walk_row).expect("walk ordinals fit i64"),
            parent_placement_ordinal: occurrence.parent.map(|parent| placement[parent]),
            rel_path: row.path.clone(),
            path_role: path_role(&row.placement),
            source_site_kind: site_kind(occurrence),
            declaring_path: declaring.map(|parent| {
                parent
                    .path
                    .clone()
                    .expect("a declaring occurrence has a path")
            }),
            declaring_role: declaring.map(|parent| path_role(&parent.placement)),
            source_site_surface_ordinal: site_ordinal(occurrence),
            depth: occurrence.depth,
            activation: occurrence.activation,
        });
        if let (Some(blob), Some(path)) = (row.blob, &row.path) {
            let scope_key = |ordinal: i64, row: &WalkRow| ScopeKey {
                rel_path: row.path.clone().expect("a scope source has a path"),
                source_role: path_role(&row.placement),
                placement_ordinal: ordinal,
                scope_ordinal: 0,
            };
            module_scopes.push(ScopeEvidence {
                key: ScopeKey {
                    rel_path: path.clone(),
                    source_role: path_role(&row.placement),
                    placement_ordinal: placement[index],
                    scope_ordinal: 0,
                },
                scope_kind: "module",
                source_oid: oid(blob)?,
                parse_variant: Vec::new(),
                scope_surface_ordinal: scope_coordinate(row)
                    .map(|coordinate| ordinals[&coordinate]),
                parent: occurrence.parent.map(|parent| {
                    scope_key(placement[parent], &rows[occurrences[parent].walk_row])
                }),
            });
        }
    }

    // Questions, each asked once per owner. Two candidates of one owner that
    // fold to one key share the fold question; it is absent only when both
    // are certified absent.
    let answers = QuestionAnswers {
        selected,
        listing_failures,
        certified: Default::default(),
    };
    // Question order: phase, owner (the unit root first), exact before fold,
    // then key.
    type QuestionOrder = (u8, Option<i64>, u8, String);
    const EXACT: (u8, &str) = (0, "exact");
    const FOLD: (u8, &str) = (1, "fold");
    let mut asked: BTreeMap<QuestionOrder, QuestionEvidence> = BTreeMap::new();
    // Deduplicate fold-bucket result rows per `(phase, kind, key)` incrementally
    // so repeated owners share one bucket (`O(unique_keys * bucket_size)`) and
    // memory stays bounded by `QUESTION_RESULT_LIMIT`.
    let mut seen_buckets: HashSet<(u8, u8, String)> = HashSet::new();
    let mut result_rows = 0_usize;
    let mut record = |phase: (u8, &'static str),
                      kind: (u8, &'static str),
                      owner: Option<i64>,
                      key: String,
                      (classification, results): (&'static str, Vec<String>)|
     -> bool {
        let bucket_results =
            if !results.is_empty() && seen_buckets.insert((phase.0, kind.0, key.clone())) {
                result_rows += results.len();
                if result_rows > QUESTION_RESULT_LIMIT {
                    return false;
                }
                results
            } else {
                Vec::new()
            };
        asked
            .entry((phase.0, owner, kind.0, key.clone()))
            .and_modify(|recorded| {
                if recorded.classification != classification {
                    recorded.classification = "unavailable";
                    recorded.results.clear();
                }
            })
            .or_insert(QuestionEvidence {
                phase: phase.1,
                kind: kind.1,
                key,
                placement_ordinal: owner,
                classification,
                results: bucket_results,
            });
        true
    };
    let root_path = stable_path(&item.target.root_path);
    for (phase, owner, path) in std::iter::once(((0, "root"), None, root_path.as_str())).chain(
        order.iter().flat_map(|&index| {
            let owner = Some(placement[index]);
            occurrences[index]
                .path_candidates
                .iter()
                .map(move |candidate| ((1, "walk"), owner, candidate.as_str()))
        }),
    ) {
        if !record(phase, EXACT, owner, path.to_owned(), answers.exact(path))
            || !record(
                phase,
                FOLD,
                owner,
                rust_case_fold_key(path),
                answers.fold(path),
            )
        {
            return Ok(Err(WalkEvidenceRefusal::ResultLimit));
        }
    }
    let counts = active_placement_counts(rows, &walk.enum_claims, &walk.rejected_paths);
    // Members in placement order: each member's occurrences, and the first
    // placed occurrence of each member file, which owns its naming questions.
    let mut member_placements: BTreeMap<(String, String), Vec<i64>> = BTreeMap::new();
    let mut naming_owners: HashMap<&str, i64> = HashMap::new();
    for &index in &order {
        let row = &rows[occurrences[index].walk_row];
        if let Some(path) = &row.path
            && row.frontier
            && row.placement_gap(&counts).is_none()
        {
            member_placements
                .entry((row.module_path.clone(), path.clone()))
                .or_default()
                .push(placement[index]);
            naming_owners.entry(path).or_insert(placement[index]);
        }
    }
    // Naming asks whether an exact path exists (a target root's `main.rs`)
    // as well as which case variants are selected, so both are recorded.
    for (rel_path, probes) in naming_probes {
        let owner = Some(
            *naming_owners
                .get(rel_path.as_str())
                .expect("a named member has a placed occurrence"),
        );
        for probe in probes {
            if !record(
                (2, "naming"),
                EXACT,
                owner,
                probe.clone(),
                answers.exact(probe),
            ) || !record(
                (2, "naming"),
                FOLD,
                owner,
                rust_case_fold_key(probe),
                answers.fold(probe),
            ) {
                return Ok(Err(WalkEvidenceRefusal::ResultLimit));
            }
        }
    }
    let questions: Vec<QuestionEvidence> = asked.into_values().collect();

    let dependencies = item
        .dependencies
        .iter()
        .zip(dependency_availability)
        .map(|((name, kind, key), available)| DependencyEvidence {
            extern_name: name.clone(),
            kind,
            assigned_key: *key,
            availability: match (key, available) {
                (None, _) => "unassigned",
                (Some(_), Some(super::DirectDependencyAvailability::Published)) => "published",
                (Some(_), Some(super::DirectDependencyAvailability::Unpublished)) => "unpublished",
                (Some(_), Some(super::DirectDependencyAvailability::Missing)) => {
                    "unsupported_manifest"
                }
                (Some(_), None) => unreachable!("an assigned dependency has selected availability"),
            },
        })
        .collect();
    let dropped_edges = item
        .target
        .dropped_dev_dependencies
        .iter()
        .map(|edge| DroppedEdgeEvidence {
            from_manifest: stable_path(&edge.from_manifest),
            to_manifest: stable_path(&edge.to_manifest),
            extern_name: edge.extern_name.clone(),
        })
        .collect();
    // The legacy walk order compares dense mount blob IDs, which differ
    // between stores. The receipt orders its walk rows by portable values
    // only; module path, path and placement lead, so members keep the legacy
    // order the topology digest hashes them in.
    let mut portable: Vec<usize> = (0..walk_rows.len()).collect();
    let portable_key = |row: &WalkRowEvidence| {
        (
            row.module_path.clone(),
            row.rel_path.clone(),
            row.placement.clone(),
            row.mount_oid.clone(),
            row.mount_start,
            row.activation,
            row.frontier,
            row.depth_capped,
            row.source_oid.clone(),
            row.scope_surface_ordinal,
            row.parent_module_path.clone(),
        )
    };
    portable.sort_by_cached_key(|index| portable_key(&walk_rows[*index]));
    for pair in portable.windows(2) {
        assert!(
            portable_key(&walk_rows[pair[0]]) != portable_key(&walk_rows[pair[1]]),
            "two walk rows share a portable key: {:?}",
            walk_rows[pair[0]]
        );
    }
    let mut walk_ordinal = vec![0_i64; walk_rows.len()];
    for (ordinal, index) in portable.iter().enumerate() {
        walk_ordinal[*index] = i64::try_from(ordinal).expect("walk ordinals fit i64");
    }
    let mut slots: Vec<Option<WalkRowEvidence>> = walk_rows.into_iter().map(Some).collect();
    let walk_rows: Vec<WalkRowEvidence> = portable
        .iter()
        .map(|index| slots[*index].take().expect("each row is placed once"))
        .collect();
    for occurrence in &mut occurrence_rows {
        occurrence.walk_ordinal = walk_ordinal
            [usize::try_from(occurrence.walk_ordinal).expect("walk ordinals are non-negative")];
    }
    Ok(Ok(WalkEvidence {
        manifest_path: stable_path(&item.target.manifest_path),
        root_path,
        compile_role,
        target_triple,
        raw_inventory_complete: item.target.inventory_complete,
        broad_target_complete,
        inventory_error: item.inventory_error.clone(),
        rows: walk_rows,
        occurrences: occurrence_rows,
        module_scopes,
        questions,
        dependencies,
        dropped_edges,
        member_placements,
    }))
}

/// Build walk evidence from a deterministic census, independently of how the
/// exporter obtained it. Missing mappings and the scope limit fail closed.
pub(super) struct EnumScopes {
    pub(super) rows: Vec<ScopeEvidence>,
    _budget: super::super::rust_inmem_solver::arena::ArenaBudget,
}

impl PartialEq for EnumScopes {
    fn eq(&self, other: &Self) -> bool {
        self.rows == other.rows
    }
}
impl Eq for EnumScopes {}
impl EnumScopes {
    pub(super) fn as_slice(&self) -> &[ScopeEvidence] {
        &self.rows
    }
}

pub(super) fn enum_scopes_from_rows<'a>(
    census: impl IntoIterator<Item = Result<(&'a str, &'a str, &'a str, Option<i64>)>>,
    evidence: &WalkEvidence,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<std::result::Result<EnumScopes, WalkEvidenceRefusal>> {
    let mut budget = super::super::rust_inmem_solver::arena::ArenaBudget::new(owner);
    let mut scratch = budget.temporary();
    scratch.ensure(
        evidence
            .module_scopes
            .len()
            .saturating_mul(192)
            .saturating_add(evidence.member_placements.len().saturating_mul(96)),
    );
    let modules: BTreeMap<i64, &ScopeEvidence> = evidence
        .module_scopes
        .iter()
        .map(|scope| (scope.key.placement_ordinal, scope))
        .collect();
    let placements: BTreeMap<(&str, &str), &Vec<i64>> = evidence
        .member_placements
        .iter()
        .map(|((module, path), values)| ((module.as_str(), path.as_str()), values))
        .collect();
    let mut next_ordinal: BTreeMap<i64, i64> = BTreeMap::new();
    let mut scopes = Vec::new();
    for row in census {
        let (container_path, module_path, rel_path, surface_ordinal) = row?;
        let Some(surface_ordinal) = surface_ordinal else {
            return Ok(Err(WalkEvidenceRefusal::MissingSurfaceMapping));
        };
        let placements = placements
            .get(&(module_path, rel_path))
            .unwrap_or_else(|| panic!("enum {container_path} is declared in a member file"));
        if scopes.len().saturating_add(placements.len()) > ENUM_SCOPE_LIMIT {
            return Ok(Err(WalkEvidenceRefusal::EnumScopeLimit));
        }
        budget.reserve_vec(&mut scopes, placements.len());
        for placement in *placements {
            let module = modules[placement];
            let ordinal = next_ordinal.entry(*placement).or_insert(0);
            *ordinal += 1;
            budget.ensure(
                module
                    .key
                    .rel_path
                    .len()
                    .saturating_mul(2)
                    .saturating_add(module.source_oid.len())
                    .saturating_add(module.parse_variant.len()),
            );
            let scope = ScopeEvidence {
                key: ScopeKey {
                    scope_ordinal: *ordinal,
                    ..module.key.clone()
                },
                scope_kind: "enum",
                source_oid: module.source_oid.clone(),
                parse_variant: module.parse_variant.clone(),
                scope_surface_ordinal: Some(surface_ordinal),
                parent: Some(module.key.clone()),
            };
            let actual = scope.key.rel_path.capacity()
                + scope
                    .parent
                    .as_ref()
                    .map_or(0, |key| key.rel_path.capacity())
                + scope.source_oid.capacity()
                + scope.parse_variant.capacity();
            let reserved = module
                .key
                .rel_path
                .len()
                .saturating_mul(2)
                .saturating_add(module.source_oid.len())
                .saturating_add(module.parse_variant.len());
            budget.ensure(actual.saturating_sub(reserved));
            scopes.push(scope);
        }
    }
    Ok(Ok(EnumScopes {
        rows: scopes,
        _budget: budget,
    }))
}

#[cfg(test)]
mod bounded_enum_census_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::cell::Cell;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17224: an over-limit enum census must stop before copying receipt scopes"
    )]
    fn over_limit_census_stops_before_reading_later_rows() {
        let mut member_placements = BTreeMap::new();
        member_placements.insert(
            ("crate".to_owned(), "src/lib.rs".to_owned()),
            vec![0; ENUM_SCOPE_LIMIT + 1],
        );
        let evidence = WalkEvidence {
            manifest_path: String::new(),
            root_path: String::new(),
            compile_role: "lib",
            target_triple: None,
            raw_inventory_complete: true,
            broad_target_complete: true,
            inventory_error: None,
            rows: Vec::new(),
            occurrences: Vec::new(),
            module_scopes: Vec::new(),
            questions: Vec::new(),
            dependencies: Vec::new(),
            dropped_edges: Vec::new(),
            member_placements,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let visits = Cell::new(0);
        let rows = std::iter::repeat_with(|| {
            visits.set(visits.get() + 1);
            Ok(("crate::E", "crate", "src/lib.rs", Some(1)))
        })
        .take(2);
        assert!(matches!(
            enum_scopes_from_rows(rows, &evidence, &owner).unwrap(),
            Err(WalkEvidenceRefusal::EnumScopeLimit)
        ));
        assert_eq!(visits.get(), 1);
        assert_eq!(owner.accounted_bytes(), 0);
    }
}

#[cfg(test)]
mod surface_ordinal_tests {
    use super::surface_ordinals_sql;
    use crate::analyzer::store::planner_statistics::pinned_plans::{pinned, plan_rows};
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use rusqlite::{Connection, params};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn walk_surface_mapping_seeks_real_schema_authority_and_coordinates() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        let query = pinned("rust_walk_surface_ordinals");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = plan_rows(&conn, &query).unwrap_or_else(|error| panic!("{state}: {error}"));
            for table in ["blob", "sets", "ids"] {
                assert!(
                    plan.iter()
                        .any(|line| line.starts_with(&format!("SEARCH {table} "))),
                    "{state}: {table} was not sought: {plan:?}"
                );
            }
            assert!(
                plan.iter()
                    .any(|line| line.contains("MATERIALIZE admitted")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .filter(|line| line.starts_with("SCAN "))
                    .all(|line| line.starts_with("SCAN admitted")
                        || line.starts_with("SCAN entry ")
                        || line.starts_with("SCAN coordinate ")),
                "{state}: unexpected scan: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|line| !line.contains("AUTOMATIC") && !line.contains("TEMP B-TREE")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    fn walk_surface_mapping_requires_the_full_structural_format() {
        let conn = Connection::open_in_memory().unwrap();
        let admissions = Arc::new(AtomicUsize::new(0));
        let probe = admissions.clone();
        conn.create_scalar_function(
            "count_readiness",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            move |ctx| {
                probe.fetch_add(1, Ordering::Relaxed);
                ctx.get::<i64>(0)
            },
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY, generation INTEGER);
             INSERT INTO analysis_epochs VALUES('rust',1);
             CREATE TABLE blobs(id INTEGER PRIMARY KEY, lang TEXT, generation INTEGER);
             CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY, facts_version INTEGER, structural_format_identity BLOB, publication_state TEXT);
             CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY, is_complete INTEGER, publication_witness INTEGER, source_facts_version INTEGER);
             CREATE TABLE readiness_fixture(blob_id INTEGER PRIMARY KEY, available INTEGER);
             CREATE VIEW source_fact_readiness AS SELECT blob_id,count_readiness(available) AS available FROM readiness_fixture;
             CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY, producer_epoch TEXT, publication_state TEXT);
             CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY, producer_epoch TEXT);
             CREATE TABLE surface_sets(set_id INTEGER PRIMARY KEY, blob_id INTEGER, generation INTEGER, source_facts_version INTEGER, go_source_version INTEGER, producer_epoch TEXT, publication_witness INTEGER, list_digest BLOB, fingerprint BLOB, admitted INTEGER NOT NULL DEFAULT 1, format_tag BLOB, UNIQUE(blob_id,list_digest));
             CREATE TABLE surface_ids(set_id INTEGER, id_space INTEGER, dense_id INTEGER, surface_ordinal INTEGER, PRIMARY KEY(set_id,id_space,dense_id));
             INSERT INTO blobs VALUES(1,'rust',1),(2,'rust',1);
             INSERT INTO readiness_fixture VALUES(1,1),(2,0);
             INSERT INTO surface_ids VALUES(1,7,3,4),(1,7,5,6),(1,2,8,9),(2,7,3,4);",
        ).unwrap();
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let epoch = crate::analyzer::store::resolution::resolution_bundle_epoch(
            crate::analyzer::Language::Rust,
        );
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(1,?1,'complete')",
            [&epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs VALUES('rust',?1)",
            [&epoch],
        )
        .unwrap();
        let list = [1_u8; 32];
        conn.execute(
            "INSERT INTO blob_meta VALUES(1,1,7,?1)",
            [identity.facts_version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(1,?1,?2,'complete')",
            params![
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint,format_tag) VALUES(1,1,1,?1,NULL,?2,7,?3,zeroblob(32),?4)",
            params![
                identity.facts_version,
                epoch,
                list.as_slice(),
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO source_fact_manifests SELECT 2,facts_version,structural_format_identity,publication_state FROM source_fact_manifests WHERE blob_id=1;
            INSERT INTO blob_meta SELECT 2,is_complete,publication_witness,source_facts_version FROM blob_meta WHERE blob_id=1;
            INSERT INTO resolution_fragment_interiors SELECT 2,producer_epoch,publication_state FROM resolution_fragment_interiors WHERE blob_id=1;
            INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint,format_tag) SELECT 2,2,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint,format_tag FROM surface_sets WHERE blob_id=1;
            UPDATE surface_sets SET admitted=COALESCE((SELECT available FROM readiness_fixture f WHERE f.blob_id=surface_sets.blob_id),0);").unwrap();
        let sql = surface_ordinals_sql();
        let batch = "[[1,[[7,3],[7,5],[2,8],[7,3]]],[2,[[7,3],[7,4]]]]";
        let mut mapped = conn
            .prepare(&sql)
            .unwrap()
            .query_map(params![batch, list.as_slice()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        mapped.sort_unstable();
        assert_eq!(
            mapped,
            [(1, 2, 8, 9), (1, 7, 3, 4), (1, 7, 3, 4), (1, 7, 5, 6)]
        );
        assert_eq!(
            admissions.swap(0, Ordering::Relaxed),
            0,
            "stored admission must not evaluate readiness per requested blob or coordinate"
        );
        let mut query = pinned("rust_walk_surface_ordinals");
        query.params = vec![batch.to_owned().into(), list.to_vec().into()];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = plan_rows(&conn, &query).unwrap_or_else(|error| panic!("{state}: {error}"));
            assert!(
                plan.iter()
                    .any(|line| line.contains("MATERIALIZE admitted")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.contains("SEARCH ids USING")
                    && line.contains("set_id=?")
                    && line.contains("id_space=?")
                    && line.contains("dense_id=?")),
                "{state}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || ["ids", "blob", "sets"]
                        .iter()
                        .any(|table| line.starts_with(&format!("SCAN {table}")))),
                "{state}: {plan:?}"
            );
        }
        let count = || {
            conn.prepare(&sql)
                .unwrap()
                .query_map(params!["[[1,[[7,3]]]]", list.as_slice()], |_| Ok(()))
                .unwrap()
                .count()
        };
        assert_eq!(count(), 1);
        conn.execute(
            "UPDATE readiness_fixture SET available=0 WHERE blob_id=1",
            [],
        )
        .unwrap();
        conn.execute("UPDATE surface_sets SET admitted=0 WHERE blob_id=1", [])
            .unwrap();
        assert_eq!(
            count(),
            0,
            "an unavailable required child refuses walk coordinates"
        );
        conn.execute(
            "UPDATE readiness_fixture SET available=1 WHERE blob_id=1",
            [],
        )
        .unwrap();
        conn.execute("UPDATE surface_sets SET admitted=1 WHERE blob_id=1", [])
            .unwrap();
        assert_eq!(count(), 1);
        let other = identity
            .witness
            .map(|mut w| {
                w[0] ^= 1;
                w
            })
            .unwrap_or([2; 32]);
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=?1",
            [other.as_slice()],
        )
        .unwrap();
        conn.execute("UPDATE surface_sets SET format_tag=?1", [other.as_slice()])
            .unwrap();
        assert_eq!(count(), 0);
    }
}
