//! Revision selection and dependency-driven invalidation for root-route products.
use super::*;

pub(super) type FileKey = (UnitKey, String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Product {
    pub(super) summary: i64,
    pub(super) blob: i64,
    pub(super) digest: [u8; 32],
}

pub(super) type Products = BTreeMap<FileKey, Product>;

struct PriorCertificate {
    revision: i64,
    derivation: [u8; 32],
    digest: [u8; 32],
    count: i64,
    incarnation: i64,
}

/// A base is useful only if its certificate still describes its reconstructed
/// authority and its selection is complete. Never infer a base from a nearby
/// revision which happened to publish some products.
pub(super) fn base(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    current: &SelectedAuthority,
    cancellation: &crate::CancellationToken,
) -> Result<Option<(i64, SelectedAuthority, Products)>> {
    let previous = conn
        .prepare_cached(
            "SELECT revision,derivation_identity,authority_digest,expected_file_count,incarnation
         FROM rust_placement_root_route_publications
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision<=?3
         ORDER BY revision DESC LIMIT 1",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| {
                Ok(PriorCertificate {
                    revision: row.get(0)?,
                    derivation: row.get(1)?,
                    digest: row.get(2)?,
                    count: row.get(3)?,
                    incarnation: row.get(4)?,
                })
            },
        )
        .optional()?;
    let Some(PriorCertificate {
        revision,
        derivation,
        digest,
        count,
        incarnation,
    }) = previous
    else {
        return Ok(None);
    };
    if derivation != current.derivation {
        return Ok(None);
    }
    let mut prior = snapshot.clone();
    prior.revision = revision;
    if revision_incarnation(conn, &prior)? != Some(incarnation) {
        return Ok(None);
    }
    let authority = if revision == snapshot.revision {
        // The caller already selected this exact revision's immutable roster.
        // Its matching digest proves it is the certificate's authority, even
        // when a seeded fixture has no historical configuration reads.
        if current.digest != digest {
            return Ok(None);
        }
        current.clone()
    } else {
        let Some(authority) = historical_authority(conn, &prior, cancellation)? else {
            return Ok(None);
        };
        if authority.digest != digest || authority.derivation != derivation {
            return Ok(None);
        }
        authority
    };
    let rows = conn
        .prepare_cached(
            "SELECT unit_key,rel_path,summary_id,blob_id,product_digest
         FROM rust_placement_root_route_selections
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_from<=?3
           AND (valid_until IS NULL OR ?3<valid_until)",
        )?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                revision
            ],
            |row| {
                Ok((
                    (row.get(0)?, row.get(1)?),
                    Product {
                        summary: row.get(2)?,
                        blob: row.get(3)?,
                        digest: row.get(4)?,
                    },
                ))
            },
        )?
        .collect::<rusqlite::Result<Products>>()?;
    if i64::try_from(rows.len()).ok() != Some(count) {
        return Ok(None);
    }
    Ok(Some((revision, authority, rows)))
}

/// Reconstruct the historical roster from the versioned summaries. Discovery's
/// single publication marker advances to the new revision before this runs;
/// each certified summary records the same feature projection it selected.
/// `base` compares the result to the prior certificate's whole-roster digest,
/// so a missing, extra, or otherwise unreconstructable unit is a cache miss.
fn historical_authority(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &crate::CancellationToken,
) -> Result<Option<SelectedAuthority>> {
    let derivation = super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let mut observations = BTreeMap::new();
    let mut query = conn.prepare_cached(
        "SELECT v.unit_key,v.summary_id,s.summary_digest,c.edition,r.digest
         FROM resolution_unit_summary_versions v
         JOIN resolution_unit_summaries s ON s.summary_id=v.summary_id
         JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=v.summary_id
         JOIN resolution_unit_summary_reads r ON r.summary_id=v.summary_id
          AND r.kind='configuration' AND r.key_digest=rust_feature_projection_read_key(v.unit_key)
         WHERE v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2
          AND v.profile_digest=zeroblob(32) AND v.valid_from<=?3
          AND (v.valid_until IS NULL OR ?3<v.valid_until)
          AND s.unit_key=v.unit_key AND s.lang='rust' AND s.unit_kind='rust_crate'
          AND s.publication_state='complete' AND s.derivation_identity=?4
          AND s.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
         ORDER BY v.unit_key",
    )?;
    let mut rows = query.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        derivation
    ])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let unit: UnitKey = row.get(0)?;
        let summary: i64 = row.get(1)?;
        let digest: [u8; 32] = row.get(2)?;
        let edition: String = row.get(3)?;
        let feature: [u8; 32] = row.get(4)?;
        if observations
            .insert(unit, (summary, digest, edition, feature))
            .is_some()
        {
            return Ok(None);
        }
    }
    finish_authority(conn, snapshot, cancellation, observations)
}

/// Return the units whose complete roster must be revisited and the individual
/// prior files selected by a changed witnessed unit or source file.
pub(super) fn affected(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    revision: i64,
    old: &SelectedAuthority,
    current: &SelectedAuthority,
) -> Result<(BTreeSet<UnitKey>, BTreeSet<FileKey>)> {
    let keys: BTreeSet<UnitKey> = old
        .units
        .keys()
        .chain(current.units.keys())
        .chain(old.unavailable.keys())
        .chain(current.unavailable.keys())
        .copied()
        .collect();
    let mut changed_units = BTreeSet::new();
    let mut changed_owners = BTreeSet::new();
    for key in keys {
        if old.unit_state_digest(&key) != current.unit_state_digest(&key) {
            changed_units.insert(key);
        }
        if old.units.get(&key).map(|v| v.summary) != current.units.get(&key).map(|v| v.summary) {
            changed_owners.insert(key);
        }
    }
    let mut dirty = BTreeSet::new();
    let mut reverse = conn.prepare_cached(
        "SELECT s.unit_key,s.rel_path FROM rust_placement_root_route_witnesses w INDEXED BY rust_placement_root_route_witnesses_consulted
         CROSS JOIN rust_placement_root_route_selections s INDEXED BY rust_placement_root_route_selections_product ON s.summary_id=w.summary_id
          AND s.rel_path=w.rel_path AND s.blob_id=w.blob_id AND s.product_digest=w.product_digest
         WHERE w.consulted_unit_key=?1 AND s.workspace_id=?2 AND s.lang='rust'
          AND s.generation=?3 AND s.valid_from<=?4 AND (s.valid_until IS NULL OR ?4<s.valid_until)",
    )?;
    for unit in changed_units {
        for row in reverse.query_map(
            params![
                unit,
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                revision
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )? {
            dirty.insert(row?);
        }
    }
    // Missing owner witness is an explicitly untracked product. It can only be
    // carried while the entire authority remains the same.
    if old.digest != current.digest {
        let mut incomplete = conn.prepare_cached(
            "SELECT s.unit_key,s.rel_path FROM rust_placement_root_route_selections s
             WHERE s.workspace_id=?1 AND s.lang='rust' AND s.generation=?2
              AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)
              AND NOT EXISTS(SELECT 1 FROM rust_placement_root_route_witnesses w
               WHERE w.summary_id=s.summary_id AND w.rel_path=s.rel_path AND w.blob_id=s.blob_id
                AND w.product_digest=s.product_digest AND w.consulted_unit_key=s.unit_key)",
        )?;
        for row in incomplete.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                revision
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )? {
            dirty.insert(row?);
        }
    }
    Ok((changed_owners, dirty))
}

/// Validate the current file attachment and its producer-owned seal in one
/// query. A withdrawn or rebuilt interior invalidates just its file group.
pub(super) fn validate_carried(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    revision: i64,
    selected: &SelectedAuthority,
    products: &Products,
    dirty: &mut BTreeSet<FileKey>,
) -> Result<()> {
    // Summaries and their placements are immutable. The certified base already
    // checked them; a changed attachment or withdrawn producer seal is enough
    // to identify the files which must run the detailed placement query again.
    let current_surface =
        super::super::surface_relations::current_surface_sql("surface", "attached");
    let sql = format!(
        "SELECT s.unit_key,s.rel_path FROM rust_placement_root_route_selections s
         LEFT JOIN rust_placement_root_route_seals seal ON seal.summary_id=s.summary_id
          AND seal.rel_path=s.rel_path AND seal.blob_id=s.blob_id AND seal.authority_digest=s.product_digest
         LEFT JOIN workspace_file_versions file ON file.workspace_id=s.workspace_id AND file.lang='rust'
          AND file.generation=s.generation AND file.input_kind='source' AND file.rel_path=s.rel_path
          AND file.valid_from<=?4 AND (file.valid_until IS NULL OR ?4<file.valid_until)
         LEFT JOIN blobs attached ON attached.id=s.blob_id AND attached.blob_oid=file.blob_oid
          AND attached.lang='rust' AND attached.generation=s.generation AND attached.parse_variant=x''
         LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=attached.id
         LEFT JOIN resolution_fragment_interiors interior ON interior.blob_id=attached.id
          AND interior.publication_state='complete'
          AND interior.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
         WHERE s.workspace_id=?1 AND s.lang='rust' AND s.generation=?2
          AND s.valid_from<=?3 AND (s.valid_until IS NULL OR ?3<s.valid_until)
          AND (seal.summary_id IS NULL OR seal.derivation_identity<>?5 OR attached.id IS NULL
           OR manifest.publication_state IS NOT 'complete' OR interior.interior_digest IS NULL
           OR interior.interior_digest<>seal.interior_digest
           OR NOT EXISTS(SELECT 1 FROM surface_sets surface WHERE surface.blob_id=attached.id
                AND surface.list_digest=?6 AND {current_surface}))"
    );
    let mut query = conn.prepare_cached(&sql)?;
    for row in query.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            revision,
            snapshot.revision,
            selected.derivation,
            *RUST_SURFACE_LIST
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )? {
        dirty.insert(row?);
    }
    for ((unit, path), product) in products {
        if selected.units.get(unit).map(|v| v.summary) != Some(product.summary) {
            dirty.insert((*unit, path.clone()));
        }
    }
    Ok(())
}

/// Install selections only after every product completed. Restrict the change
/// to this certificate's interval; historical republication must not alter a
/// later certified selection.
pub(super) fn install(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    products: &Products,
) -> Result<()> {
    let next: Option<i64> = conn
        .prepare_cached(
            "SELECT min(revision) FROM rust_placement_root_route_publications
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>?3",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| row.get(0),
        )?;
    type Interval = (i64, i64, Option<i64>, Product);
    let mut intervals: BTreeMap<FileKey, Vec<Interval>> = BTreeMap::new();
    let mut query = conn.prepare_cached(
        "SELECT unit_key,rel_path,rowid,valid_from,valid_until,summary_id,blob_id,product_digest
         FROM rust_placement_root_route_selections
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2
           AND (valid_until IS NULL OR valid_until>valid_from)
           AND (valid_until IS NULL OR valid_until>?3) AND (?4 IS NULL OR valid_from<?4)
         ORDER BY unit_key,rel_path,valid_from,rowid",
    )?;
    for row in query.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            next
        ],
        |row| {
            Ok((
                (row.get(0)?, row.get(1)?),
                (
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    Product {
                        summary: row.get(5)?,
                        blob: row.get(6)?,
                        digest: row.get(7)?,
                    },
                ),
            ))
        },
    )? {
        let (key, interval) = row?;
        intervals.entry(key).or_default().push(interval);
    }
    let keys: BTreeSet<_> = intervals.keys().chain(products.keys()).cloned().collect();
    for (unit, path) in keys {
        let desired = products.get(&(unit, path.clone()));
        let existing = intervals.remove(&(unit, path.clone())).unwrap_or_default();
        // A single identical interval which covers the entire window requires no write.
        if let (Some(want), [(_, from, until, have)]) = (desired, existing.as_slice()) {
            if want == have
                && *from <= snapshot.revision
                && match (until, next) {
                    (None, _) => true,
                    (Some(end), Some(bound)) => *end >= bound,
                    _ => false,
                }
            {
                continue;
            }
        } else if desired.is_none() && existing.is_empty() {
            continue;
        }
        for (rowid, from, until, product) in existing {
            // Preserve every prior version, including an empty same-revision
            // version. The implicit rowid makes repeated publication at one
            // revision independent of the old version's starting coordinate.
            let close_at = from.max(snapshot.revision);
            sealed_families::prepare_cached(
                conn,
                "UPDATE rust_placement_root_route_selections SET valid_until=?1 WHERE rowid=?2",
            )?
            .execute(params![close_at, rowid])?;
            if let Some(boundary) = next
                && until.is_none_or(|end| end > boundary)
            {
                insert_interval(conn, snapshot, &unit, &path, boundary, until, &product)?;
            }
        }
        if let Some(product) = desired {
            insert_interval(
                conn,
                snapshot,
                &unit,
                &path,
                snapshot.revision,
                next,
                product,
            )?;
        }
    }
    Ok(())
}

fn insert_interval(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit: &UnitKey,
    path: &str,
    from: i64,
    until: Option<i64>,
    product: &Product,
) -> Result<()> {
    sealed_families::prepare_cached(conn,
        "INSERT INTO rust_placement_root_route_selections(workspace_id,lang,generation,unit_key,rel_path,valid_from,valid_until,summary_id,blob_id,product_digest) VALUES(?1,'rust',?2,?3,?4,?5,?6,?7,?8,?9)")?
        .execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,unit,path,from,until,product.summary,product.blob,product.digest])?;
    Ok(())
}
