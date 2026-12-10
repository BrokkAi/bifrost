//! Shared positional SQLite JSONB rows for whole-parent class-set payloads.
//!
//! BLOB scalars travel as hex strings. Hydration SQL validates their JSON type
//! and hex round trip before unhex, so bad optional values cannot become NULL.

use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, ToSql, params};
use serde_json::Value;

use super::{Result, StoreError};

#[derive(Default)]
pub(super) struct JsonRows(Vec<Value>);

impl JsonRows {
    pub(super) fn push(&mut self, values: &[&dyn ToSql]) -> Result<()> {
        let row = values
            .iter()
            .map(|value| {
                let output = value.to_sql()?;
                let value = match &output {
                    ToSqlOutput::Borrowed(value) => *value,
                    ToSqlOutput::Owned(value) => ValueRef::from(value),
                    _ => return Err(StoreError::new("unsupported class-set JSONB SQL value")),
                };
                Ok(match value {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => Value::from(value),
                    ValueRef::Text(value) => {
                        Value::from(std::str::from_utf8(value).map_err(|error| {
                            StoreError::new(format!("class-set JSONB text: {error}"))
                        })?)
                    }
                    ValueRef::Blob(value) => Value::from(
                        value
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<String>(),
                    ),
                    ValueRef::Real(_) => {
                        return Err(StoreError::new("unexpected real class-set value"));
                    }
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.0.push(Value::Array(row));
        Ok(())
    }

    pub(super) fn encode(self) -> Result<String> {
        serde_json::to_string(&self.0)
            .map_err(|error| StoreError::new(format!("encode class-set JSONB: {error}")))
    }

    pub(super) fn publish(
        self,
        conn: &Connection,
        table: &str,
        key: &str,
        id: i64,
        column: &str,
    ) -> Result<()> {
        let json = self.encode()?;
        conn.execute(&format!(
            "UPDATE {table} SET {column}=jsonb(?1), {column}_bytes=length(jsonb(?1)) WHERE {key}=?2"
        ), params![json, id])?;
        Ok(())
    }
}

/// All scalar sizes are admitted before inspecting any family's payload: every
/// declared `{column}_bytes` is non-negative and their sum is within the
/// caller's bound, derived from already-admitted scalar counts and text
/// budgets, before any `length`, `json_valid` or `json_each` touches a payload.
/// Table/column names are static store-owned identifiers, never request data.
pub(super) fn admit_and_validate(
    conn: &Connection,
    table: &str,
    key: &str,
    id: i64,
    families: &[(&str, usize, usize)],
    max_total_bytes: usize,
) -> Result<()> {
    let mut total_bytes = 0usize;
    for &(column, _, _) in families {
        let bytes: i64 = conn.query_row(
            &format!("SELECT {column}_bytes FROM {table} WHERE {key}=?1"),
            [id],
            |row| row.get(0),
        )?;
        let bytes = usize::try_from(bytes)
            .map_err(|_| StoreError::corrupt("negative class-set JSONB byte size"))?;
        total_bytes = total_bytes.saturating_add(bytes);
        if total_bytes > max_total_bytes {
            return Err(StoreError::corrupt(format!(
                "class-set JSONB byte size exceeds admitted bound: {total_bytes} > {max_total_bytes}"
            )));
        }
    }
    for &(column, width, count) in families {
        let valid: bool = conn.query_row(
            &format!(
                "SELECT CASE WHEN length({column})={column}_bytes AND json_valid({column},8) THEN
               json_type({column})='array' AND json_array_length({column})=?2
               AND NOT EXISTS (SELECT 1 FROM json_each({column}) AS entry
                 WHERE entry.type<>'array' OR json_array_length(entry.value)<>?3)
             ELSE 0 END FROM {table} WHERE {key}=?1"
            ),
            params![id, count, width],
            |row| row.get(0),
        )?;
        if !valid {
            return Err(StoreError::corrupt(
                "invalid class-set JSONB family shape or size",
            ));
        }
    }
    Ok(())
}
