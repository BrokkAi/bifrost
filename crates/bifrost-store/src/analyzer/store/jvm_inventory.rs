//! JVM inventory reads sharing one SQLite snapshot.
use super::StoreError;
use super::{AnalyzerStore, Result};
pub use brokk_bifrost_store_api::jvm_inventory::JvmInventoryMemberRow;

pub(super) const PROVIDER_EXISTS: &str =
    "SELECT EXISTS(SELECT 1 FROM jvm_external_owners WHERE provider_id=?1)";
pub(super) const MEMBERS: &str = "SELECT provider_id, owner_fqn, ordinal, member_name, is_static, json(parameters_jsonb) FROM jvm_external_owner_members member WHERE provider_id IN (SELECT value FROM json_each(?1)) AND member_kind IN ('method', 'constructor') AND (SELECT count(*) FROM jvm_external_owners owner WHERE owner.owner_fqn=member.owner_fqn AND owner.provider_id IN (SELECT value FROM json_each(?1)))=1 ORDER BY provider_id,owner_fqn,ordinal";

impl AnalyzerStore {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn jvm_inventory_provider_exists(&self, provider: &str) -> Result<bool> {
        Ok(self
            .read_conn()?
            .prepare_cached(PROVIDER_EXISTS)?
            .query_row([provider], |row| row.get(0))?)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn jvm_inventory_digests(&self, providers: &[String]) -> Result<Vec<(String, [u8; 32])>> {
        let conn = self.read_conn()?;
        let snapshot = conn.unchecked_transaction()?;
        providers
            .iter()
            .map(|provider| {
                Ok((
                    provider.clone(),
                    Self::jvm_external_provider_inventory_digest_in_snapshot(&snapshot, provider)?,
                ))
            })
            .collect()
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn visit_jvm_inventory_snapshot<F>(
        &self,
        providers: &[String],
        mut visit: F,
    ) -> Result<Vec<(String, [u8; 32])>>
    where
        F: FnMut(JvmInventoryMemberRow<'_>) -> Result<()>,
    {
        let conn = self.read_conn()?;
        let snapshot = conn.unchecked_transaction()?;
        let digests = providers
            .iter()
            .map(|provider| {
                Ok((
                    provider.clone(),
                    Self::jvm_external_provider_inventory_digest_in_snapshot(&snapshot, provider)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let providers = serde_json::to_string(providers).expect("string providers serialize");
        let mut statement = snapshot.prepare_cached(MEMBERS)?;
        let mut rows = statement.query([providers])?;
        while let Some(row) = rows.next()? {
            visit(JvmInventoryMemberRow {
                provider: row
                    .get_ref(0)?
                    .as_str()
                    .map_err(|error| StoreError::new(error.to_string()))?,
                owner: row
                    .get_ref(1)?
                    .as_str()
                    .map_err(|error| StoreError::new(error.to_string()))?,
                ordinal: row.get(2)?,
                name: row
                    .get_ref(3)?
                    .as_str()
                    .map_err(|error| StoreError::new(error.to_string()))?,
                is_static: row.get(4)?,
                parameters_json: row
                    .get_ref(5)?
                    .as_str()
                    .map_err(|error| StoreError::new(error.to_string()))?,
            })?;
        }
        Ok(digests)
    }

    pub fn jvm_inventory_writable(&self) -> Result<bool> {
        self.conn.execute(|conn| -> Result<bool> {
            Ok(!conn.is_readonly(rusqlite::MAIN_DB)?
                && !conn.pragma_query_value(None, "query_only", |row| row.get::<_, bool>(0))?)
        })
    }
}

pub use brokk_bifrost_store_api::jvm_inventory::JvmCatalogProjectionRecords;

#[cfg(any(test, feature = "test-support"))]
pub(super) use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::{
    CATALOG_MEMBERS, CATALOG_TYPES,
};

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use rusqlite::{Connection, params};

    use super::{AnalyzerStore, MEMBERS};
    use crate::analyzer::store::planner_statistics::tests::{explain_pin, pinned};

    fn populate_jvm_inventory_plan_fixture(conn: &Connection) {
        for (provider, sha) in [("provider", "a".repeat(64)), ("other", "b".repeat(64))] {
            conn.execute(
                "INSERT INTO jvm_external_provider_publications(
                    provider_id, semantic_sha256, source_identity,
                    publication_state, projection_identity
                 ) VALUES(?1, ?2, ?1, 'uncertified', zeroblob(32))",
                params![provider, sha],
            )
            .unwrap();
            for owner_idx in 0..32 {
                let owner = format!("pkg.{provider}.Owner{owner_idx}");
                conn.execute(
                    "INSERT INTO jvm_external_owners(
                        provider_id, owner_fqn, callables_complete,
                        values_complete, types_complete, supertypes_complete
                     ) VALUES(?1, ?2, 1, 1, 1, 1)",
                    params![provider, owner],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO jvm_external_owner_members(
                        provider_id, owner_fqn, ordinal, member_name, member_kind,
                        visibility, is_static, signature_present,
                        callable_family_complete, parameters_jsonb
                     ) VALUES(?1, ?2, 0, 'run', 'method', 'public', 0, 1, 1, jsonb('[]'))",
                    params![provider, owner],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO jvm_external_owner_members(
                        provider_id, owner_fqn, ordinal, member_name, member_kind,
                        visibility, is_static, signature_present,
                        callable_family_complete, parameters_jsonb
                     ) VALUES(?1, ?2, 1, 'flag', 'field', 'public', 0, 1, 1, jsonb('[]'))",
                    params![provider, owner],
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn jvm_inventory_pinned_queries_use_keyed_lookups_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        populate_jvm_inventory_plan_fixture(&conn);

        let visited: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM ({MEMBERS})"),
                [r#"["provider"]"#],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(visited, 32);

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);

            let exists_plan = explain_pin(&conn, &pinned("jvm_inventory_provider_exists"));
            assert!(
                exists_plan
                    .iter()
                    .any(|detail| detail.contains("SEARCH jvm_external_owners USING PRIMARY KEY")),
                "jvm_inventory_provider_exists must seek primary key {state}: {exists_plan:#?}"
            );
            assert!(
                !exists_plan
                    .iter()
                    .any(|detail| detail.contains("SCAN jvm_external_owners")
                        || detail.contains("AUTOMATIC")),
                "jvm_inventory_provider_exists must not scan or build automatic index {state}: {exists_plan:#?}"
            );

            let members_plan = explain_pin(&conn, &pinned("jvm_inventory_members"));
            assert!(
                members_plan
                    .iter()
                    .any(|detail| detail.contains("SEARCH member USING PRIMARY KEY")),
                "jvm_inventory_members must seek member primary key {state}: {members_plan:#?}"
            );
            assert!(
                members_plan
                    .iter()
                    .any(|detail| detail.contains("SEARCH owner USING PRIMARY KEY")),
                "jvm_inventory_members must seek owner primary key {state}: {members_plan:#?}"
            );
            assert!(
                !members_plan.iter().any(|detail| {
                    detail.contains("SCAN member")
                        || detail.contains("SCAN owner")
                        || detail.contains("SCAN jvm_external_owner")
                        || detail.contains("AUTOMATIC")
                }),
                "jvm_inventory_members must not scan inventory tables {state}: {members_plan:#?}"
            );
        }
    }
}
