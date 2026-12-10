//! One JSONB payload per blob for the non-Rust language source-fact families.
//!
//! JS/TS, PHP, Python and Ruby each publish one `source_<family>_arenas` row
//! whose `payload_jsonb` holds the whole family as nested positional arrays.
//! Every reader loads that row by `blob_id` and rebuilds the family in memory;
//! no statement selects inside a family. The decoders here are total: a
//! missing field, a wrong JSON type, an out-of-range number or an unknown tag
//! is a `StoreError::corrupt`, never a panic.

use super::super::Result;
use super::super::StoreError;

use rusqlite::{Connection, OptionalExtension};

pub use serde_json::{Value, json};

/// Insert `payload` as JSONB. `sql` is
/// `INSERT INTO source_<family>_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))`.
#[doc(hidden)]
pub fn insert_arena(
    conn: &Connection,
    sql: &str,
    blob_id: i64,
    family: &str,
    payload: &Value,
) -> Result<()> {
    let text = serde_json::to_string(payload)
        .map_err(|error| StoreError::new(format!("encode {family} arena: {error}")))?;
    conn.prepare_cached(sql)?
        .execute(rusqlite::params![blob_id, text])?;
    Ok(())
}

/// Load one blob's payload. `sql` is
/// `SELECT json(payload_jsonb) FROM source_<family>_arenas WHERE blob_id = ?1`.
/// A sealed manifest without its arena row is a corrupt publication.
#[doc(hidden)]
pub fn load_arena(conn: &Connection, sql: &str, blob_id: i64, family: &str) -> Result<Value> {
    let text = conn
        .prepare_cached(sql)?
        .query_row([blob_id], |row| row.get::<_, String>(0))
        .optional()?
        .ok_or_else(|| StoreError::corrupt(format!("{family} arena row is missing")))?;
    serde_json::from_str(&text)
        .map_err(|error| StoreError::corrupt(format!("invalid {family} arena JSON: {error}")))
}

fn wrong(label: &str, expected: &str, value: &Value) -> StoreError {
    StoreError::corrupt(format!(
        "invalid {label}: expected {expected}, found {value}"
    ))
}

/// A JSON array of any length.
#[doc(hidden)]
pub fn array<'a>(value: &'a Value, label: &str) -> Result<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| wrong(label, "an array", value))
}

/// A JSON array of exactly `N` elements, so constant indexing cannot fail.
#[doc(hidden)]
pub fn tuple<'a, const N: usize>(value: &'a Value, label: &str) -> Result<&'a [Value; N]> {
    <&[Value; N]>::try_from(array(value, label)?)
        .map_err(|_| wrong(label, &format!("an array of {N} elements"), value))
}

/// A non-negative integer that fits `u32`.
#[doc(hidden)]
pub fn uint32(value: &Value, label: &str) -> Result<u32> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| wrong(label, "a u32", value))
}

/// A non-negative integer that fits `usize`.
#[doc(hidden)]
pub fn index(value: &Value, label: &str) -> Result<usize> {
    value
        .as_u64()
        .and_then(|number| usize::try_from(number).ok())
        .ok_or_else(|| wrong(label, "an index", value))
}

/// A small tag number; the caller maps it to its enum and rejects unknown tags.
#[doc(hidden)]
pub fn tag(value: &Value, label: &str) -> Result<u8> {
    value
        .as_u64()
        .and_then(|number| u8::try_from(number).ok())
        .ok_or_else(|| wrong(label, "a tag", value))
}

#[doc(hidden)]
pub fn flag(value: &Value, label: &str) -> Result<bool> {
    value
        .as_bool()
        .ok_or_else(|| wrong(label, "a boolean", value))
}

#[doc(hidden)]
pub fn text<'a>(value: &'a Value, label: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| wrong(label, "a string", value))
}

/// A string that must not be empty. SQL `length()` stops at a NUL, so a string
/// that starts with one counts as empty there and is rejected here too.
#[doc(hidden)]
pub fn nonempty_text<'a>(value: &'a Value, label: &str) -> Result<&'a str> {
    let text = text(value, label)?;
    if text.is_empty() || text.starts_with('\0') {
        return Err(wrong(label, "a nonempty string", value));
    }
    Ok(text)
}

/// A string with at least one byte. This mirrors the SQL CHECK
/// `length(CAST(x AS BLOB)) > 0`, which counts bytes, so a string that starts
/// with a NUL is accepted (unlike `nonempty_text`, which mirrors `length(x) > 0`).
#[doc(hidden)]
pub fn nonempty_blob_text<'a>(value: &'a Value, label: &str) -> Result<&'a str> {
    let text = text(value, label)?;
    if text.is_empty() {
        return Err(wrong(label, "a nonempty string", value));
    }
    Ok(text)
}

/// `null` is `None`; anything else is decoded by `decode`.
#[doc(hidden)]
pub fn optional<'a, T>(
    value: &'a Value,
    decode: impl FnOnce(&'a Value) -> Result<T>,
) -> Result<Option<T>> {
    if value.is_null() {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

/// An array whose every element is decoded by `decode`.
#[doc(hidden)]
pub fn list<'a, T>(
    value: &'a Value,
    label: &str,
    mut decode: impl FnMut(&'a Value) -> Result<T>,
) -> Result<Vec<T>> {
    array(value, label)?.iter().map(&mut decode).collect()
}

/// An array of nonempty strings.
#[doc(hidden)]
pub fn names(value: &Value, label: &str) -> Result<Vec<String>> {
    list(value, label, |entry| {
        nonempty_text(entry, label).map(str::to_owned)
    })
}

/// An array of strings that `nonempty_blob_text` accepts.
#[doc(hidden)]
pub fn blob_names(value: &Value, label: &str) -> Result<Vec<String>> {
    list(value, label, |entry| {
        nonempty_blob_text(entry, label).map(str::to_owned)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoders_reject_wrong_shapes() {
        assert!(uint32(&json!(-1), "n").unwrap_err().is_corrupt());
        assert!(uint32(&json!(4294967296u64), "n").unwrap_err().is_corrupt());
        assert!(tuple::<2>(&json!([1]), "t").unwrap_err().is_corrupt());
        assert!(tuple::<2>(&json!([1, 2, 3]), "t").unwrap_err().is_corrupt());
        assert!(flag(&json!(1), "b").unwrap_err().is_corrupt());
        assert!(nonempty_text(&json!(""), "s").unwrap_err().is_corrupt());
        assert!(
            nonempty_text(&json!("\u{0}a"), "s")
                .unwrap_err()
                .is_corrupt()
        );
        assert!(names(&json!(["a", 1]), "s").unwrap_err().is_corrupt());
        assert_eq!(nonempty_blob_text(&json!("\u{0}a"), "s").unwrap(), "\u{0}a");
        assert!(
            nonempty_blob_text(&json!(""), "s")
                .unwrap_err()
                .is_corrupt()
        );
        assert_eq!(blob_names(&json!(["\u{0}a", "b"]), "s").unwrap().len(), 2);
        assert!(blob_names(&json!(["a", ""]), "s").unwrap_err().is_corrupt());
        assert_eq!(uint32(&json!(7), "n").unwrap(), 7);
        assert_eq!(optional(&Value::Null, |v| uint32(v, "n")).unwrap(), None);
    }

    #[test]
    fn arena_round_trips_through_sqlite_jsonb_and_reports_missing_and_malformed_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE arenas(blob_id INTEGER PRIMARY KEY, payload_jsonb BLOB NOT NULL
               CHECK(json_valid(payload_jsonb, 8)));",
        )
        .unwrap();
        let insert = "INSERT INTO arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";
        let select = "SELECT json(payload_jsonb) FROM arenas WHERE blob_id = ?1";
        let payload = json!([[1, "a\u{0}b", null], [true, ["x"]]]);
        insert_arena(&conn, insert, 1, "test", &payload).unwrap();
        assert_eq!(load_arena(&conn, select, 1, "test").unwrap(), payload);
        assert!(
            load_arena(&conn, select, 2, "test")
                .unwrap_err()
                .is_corrupt()
        );
        conn.execute_batch("PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        conn.execute("INSERT INTO arenas VALUES(3, X'FF')", [])
            .unwrap();
        assert!(load_arena(&conn, select, 3, "test").is_err());
    }
}
