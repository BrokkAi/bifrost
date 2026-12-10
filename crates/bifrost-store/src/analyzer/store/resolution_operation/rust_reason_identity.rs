//! Content coordinates for the store-local blob IDs that Rust completion
//! reasons carry in their evidence (#15816).
//!
//! `blobs.id` is allocated by whichever store indexed the blob first, so the
//! same file receives different IDs in a fresh and a warm store. A reason
//! identity (and the order of an evidence array) must not depend on that
//! allocation. These helpers replace every integer blob reference with the
//! blob's content coordinate, `(blob_oid, lang, parse_variant)` plus the
//! selected workspace-relative paths, and leave every content-bound occurrence
//! coordinate (`declaration_id`, `invocation_occurrence`, `import_ordinal`,
//! `binder_scope`, `site`, `rel_path`, `module`) untouched.
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashMap;

/// The content coordinate of one store-local blob ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct NormalizedBlobCoord {
    /// `None` when `blobs` holds no row for the ID.
    blob: Option<(String, String, Vec<u8>)>,
    paths: Vec<String>,
}

impl NormalizedBlobCoord {
    pub(in crate::analyzer::store) fn to_json(&self) -> serde_json::Value {
        let mut json = match &self.blob {
            Some((blob_oid, lang, parse_variant)) => serde_json::json!({
                "blob_oid": blob_oid,
                "lang": lang,
                "parse_variant": parse_variant.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                "paths": self.paths,
            }),
            None => serde_json::json!({"unavailable_blob": true, "paths": self.paths}),
        };
        json.sort_all_objects();
        json
    }
}

/// Resolves blob IDs to content coordinates, one lookup per distinct ID.
#[derive(Default)]
pub(in crate::analyzer::store) struct BlobCoordinates {
    content: HashMap<i64, Option<(String, String, Vec<u8>)>>,
    paths: HashMap<i64, Vec<String>>,
    /// Whether the selection's mount relation exists on this connection,
    /// checked once and only when an ID without an explicit path is seen.
    mounts: Option<bool>,
}

impl BlobCoordinates {
    fn coordinate(
        &mut self,
        conn: &Connection,
        blob_id: i64,
        explicit_path: Option<&str>,
    ) -> rusqlite::Result<NormalizedBlobCoord> {
        let blob = self.content(conn, blob_id)?;
        let paths = if let Some(path) = explicit_path {
            vec![path.to_owned()]
        } else if let Some(paths) = self.paths.get(&blob_id) {
            paths.clone()
        } else {
            let paths = self.selected_paths(conn, blob_id)?;
            self.paths.insert(blob_id, paths.clone());
            paths
        };
        Ok(NormalizedBlobCoord { blob, paths })
    }

    fn content(
        &mut self,
        conn: &Connection,
        blob_id: i64,
    ) -> rusqlite::Result<Option<(String, String, Vec<u8>)>> {
        if let Some(blob) = self.content.get(&blob_id) {
            return Ok(blob.clone());
        }
        let blob = conn
            .prepare_cached("SELECT blob_oid, lang, parse_variant FROM main.blobs WHERE id=?1")?
            .query_row([blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .optional()?;
        self.content.insert(blob_id, blob.clone());
        Ok(blob)
    }

    /// The sorted paths at which the selected snapshot mounts the blob. A blob
    /// the selection does not mount, or a connection without the selection's
    /// mount relation, has none: the coordinate never reads the live
    /// workspace, so an edit to an unrelated live file cannot move the
    /// identity of a reason about an unchanged selected snapshot.
    fn selected_paths(&mut self, conn: &Connection, blob_id: i64) -> rusqlite::Result<Vec<String>> {
        let mounts = match self.mounts {
            Some(mounts) => mounts,
            None => {
                let mounts = conn
                    .prepare_cached("SELECT 1 FROM sqlite_temp_master WHERE name=?1")?
                    .exists(["selected_resolution_mounts"])?;
                self.mounts = Some(mounts);
                mounts
            }
        };
        if !mounts {
            return Ok(Vec::new());
        }
        conn.prepare_cached(
            "SELECT DISTINCT persisted_relative_path FROM temp.selected_resolution_mounts \
                 WHERE blob_id=?1 ORDER BY persisted_relative_path",
        )?
        .query_map([blob_id], |row| row.get(0))?
        .collect()
    }
}

/// The content coordinate of `blob_id`. With `explicit_path`, that path is the
/// blob's only path; otherwise the selected workspace's mounts of it.
pub(in crate::analyzer::store) fn normalize_blob_for_identity(
    conn: &Connection,
    coordinates: &std::cell::RefCell<BlobCoordinates>,
    blob_id: i64,
    explicit_path: Option<&str>,
) -> rusqlite::Result<NormalizedBlobCoord> {
    coordinates
        .borrow_mut()
        .coordinate(conn, blob_id, explicit_path)
}

/// `detail` with every integer `member_blob` and `blob` replaced by its content
/// coordinate, object keys sorted, and each `evidence` and `targets` array
/// ordered by its normalized elements (after normalizing every element), so the result is identical in every
/// store that holds the same content. Text that is not JSON is returned as is.
///
/// The normalized text is for hashing only: the unnormalized detail is what
/// public evidence renders, with `member_blob` rewritten to a member path.
pub(super) fn normalize_reason_detail_for_identity(
    conn: &Connection,
    coordinates: &std::cell::RefCell<BlobCoordinates>,
    detail: &str,
) -> rusqlite::Result<String> {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(detail) else {
        return Ok(detail.to_owned());
    };
    normalize_value(conn, &mut coordinates.borrow_mut(), &mut value)?;
    sort_evidence_arrays_by_content(&mut value);
    Ok(brokk_bifrost_core::sorted_json::key_sorted_json(value))
}

// Recursion depth is bounded by serde_json's own parse depth limit.
fn normalize_value(
    conn: &Connection,
    coordinates: &mut BlobCoordinates,
    value: &mut serde_json::Value,
) -> rusqlite::Result<()> {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                normalize_value(conn, coordinates, item)?;
            }
        }
        serde_json::Value::Object(fields) => {
            for key in ["member_blob", "blob"] {
                if let Some(slot) = fields.get_mut(key)
                    && let Some(blob_id) = slot.as_i64()
                {
                    *slot = coordinates.coordinate(conn, blob_id, None)?.to_json();
                }
            }
            for field in fields.values_mut() {
                normalize_value(conn, coordinates, field)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Order every `evidence` and `targets` array by its elements' key-sorted
/// serialization, keeping duplicates. Run it after each element holds only
/// content (normalized coordinates, or rendered paths and source sites), so
/// the order is the same in every store.
pub(super) fn sort_evidence_arrays_by_content(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                sort_evidence_arrays_by_content(item);
            }
        }
        serde_json::Value::Object(fields) => {
            for (key, field) in fields.iter_mut() {
                sort_evidence_arrays_by_content(field);
                if matches!(key.as_str(), "evidence" | "targets")
                    && let serde_json::Value::Array(items) = field
                {
                    for item in items.iter_mut() {
                        item.sort_all_objects();
                    }
                    items.sort_by_cached_key(|item| item.to_string());
                }
            }
        }
        _ => {}
    }
}
