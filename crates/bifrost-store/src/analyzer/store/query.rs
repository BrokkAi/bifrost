use super::Result;
use crate::gitblob::ParseVariant;
pub use brokk_bifrost_store_api::query::*;
pub(super) const SELECTED_PARSE_VARIANTS_SQL: &str = "SELECT requested.key,
    (SELECT files.parse_variant FROM workspace_files AS files
              WHERE files.lang = ?1 AND files.generation = ?2
                AND files.rel_path = requested.value)
    FROM json_each(?3) AS requested";

impl super::AnalyzerStore {
    /// Select only this request's paths from the revisioned source view.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_parse_variants_for_paths(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<Vec<Option<ParseVariant>>> {
        let conn = self.read_conn_for_workspace(
            &[(snapshot.lang.clone(), snapshot.clone())]
                .into_iter()
                .collect(),
        )?;
        let encoded = serde_json::to_string(paths).expect("path strings serialize");
        let mut statement = conn.prepare_cached(SELECTED_PARSE_VARIANTS_SQL)?;
        let rows = statement.query_map(
            rusqlite::params![snapshot.lang, snapshot.generation.0, encoded],
            |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, Option<ParseVariant>>(1)?,
                ))
            },
        )?;
        let mut variants = vec![None; paths.len()];
        for row in rows {
            let (ordinal, variant) = row?;
            variants[ordinal] = variant;
        }
        Ok(variants)
    }
}
