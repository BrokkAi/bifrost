/// Read a JSON text column, classifying invalid UTF-8 as persisted corruption.
pub(crate) fn stored_json_column<I: rusqlite::RowIndex, T: rusqlite::types::FromSql>(
    row: &rusqlite::Row<'_>,
    index: I,
) -> crate::analyzer::store::Result<T> {
    row.get(index).map_err(|error| match error {
        rusqlite::Error::FromSqlConversionFailure(..) | rusqlite::Error::Utf8Error(..) => {
            crate::analyzer::store::StoreError::corrupt(format!(
                "invalid stored JSON text: {error}"
            ))
        }
        other => other.into(),
    })
}
