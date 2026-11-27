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
const ENUM_SCOPE_LIMIT: usize = 1 << 16;

const SURFACE_ORDINALS_SQL: &str =
    "SELECT entry.value->>0,entry.value->>1,entry.value->>2,ids.surface_ordinal
     FROM json_each(?1) AS entry
     JOIN main.surface_sets AS sets ON sets.blob_id=entry.value->>0 AND sets.list_digest=?2
     JOIN main.surface_ids AS ids ON ids.set_id=sets.set_id
      AND ids.id_space=entry.value->>1 AND ids.dense_id=entry.value->>2";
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
    let mut ordinals = HashMap::with_capacity(coordinates.len());
    let encoded = serde_json::to_string(&coordinates).expect("coordinates serialize");
    let mut statement = conn.prepare_cached(SURFACE_ORDINALS_SQL)?;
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
    if ordinals.len() != coordinates.len()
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
    let counts = active_placement_counts(rows);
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

/// The enum scopes of the census `derivation::stage_enum_census` staged
/// on `conn`: under each member occurrence, its file's enums in container
/// path order, numbered from 1 after the occurrence's module scope.
pub(super) fn enum_scopes(
    conn: &Connection,
    evidence: &WalkEvidence,
) -> Result<std::result::Result<Vec<ScopeEvidence>, WalkEvidenceRefusal>> {
    let mut statement = conn.prepare_cached(derivation::ENUM_SCOPE_CENSUS_SQL)?;
    let census = statement.query_map(
        [crate::analyzer::store::surface_relations::surface_list_digest("rust").as_slice()],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let modules: BTreeMap<i64, &ScopeEvidence> = evidence
        .module_scopes
        .iter()
        .map(|scope| (scope.key.placement_ordinal, scope))
        .collect();
    let mut next_ordinal: BTreeMap<i64, i64> = BTreeMap::new();
    let mut scopes = Vec::new();
    // The census streams, so a refusal stops reading at the first enum past
    // the bound.
    for row in census {
        let (container_path, module_path, rel_path, surface_ordinal) = row?;
        let Some(surface_ordinal) = surface_ordinal else {
            return Ok(Err(WalkEvidenceRefusal::MissingSurfaceMapping));
        };
        let placements = evidence
            .member_placements
            .get(&(module_path, rel_path))
            .unwrap_or_else(|| panic!("enum {container_path} is declared in a member file"));
        // A file placed many times by nested `include!`s repeats its enums
        // under every placement, so scopes grow with placements times enums
        // while occurrences and question results stay within their bounds.
        if scopes.len() + placements.len() > ENUM_SCOPE_LIMIT {
            return Ok(Err(WalkEvidenceRefusal::EnumScopeLimit));
        }
        for placement in placements {
            let module = modules[placement];
            let ordinal = next_ordinal.entry(*placement).or_insert(0);
            *ordinal += 1;
            scopes.push(ScopeEvidence {
                key: ScopeKey {
                    scope_ordinal: *ordinal,
                    ..module.key.clone()
                },
                scope_kind: "enum",
                source_oid: module.source_oid.clone(),
                parse_variant: module.parse_variant.clone(),
                scope_surface_ordinal: Some(surface_ordinal),
                parent: Some(module.key.clone()),
            });
        }
    }
    Ok(Ok(scopes))
}
