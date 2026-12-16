use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::*;
use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen;
pub use brokk_bifrost_store_api::model_catalog::{
    CatalogParam, CatalogReadError, CatalogRowError, CatalogRowReader, CatalogValue,
    CatalogValueType, OwnedCatalogColumn, OwnedCatalogRow, OwnedCatalogRows,
};
use std::sync::Arc;

pub use brokk_bifrost_store_api::model_catalog::ReaderBinding;

/// The 3b-3 placeholder: every shard stays on the activation reader until
/// sub-step (e) replaces this with the request's pinned reader.
#[derive(Debug)]
pub struct ActivationRowReaderSource {
    reader: Arc<dyn ActivationCatalogReader>,
    binding: ReaderBinding,
}

impl ActivationRowReaderSource {
    pub fn new(reader: Arc<dyn ActivationCatalogReader>, active_model_set_hash: &str) -> Self {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(b"activation-row-reader-v1");
        digest.update(active_model_set_hash.as_bytes());
        Self {
            reader,
            binding: ReaderBinding(digest.finalize().into()),
        }
    }
}

impl RequestRowReaderSource for ActivationRowReaderSource {
    fn reads_through_activation(&self) -> bool {
        true
    }
    fn jvm_reader(
        &self,
        _activation: &crate::analyzer::store::active_models::ResolvedActiveSemanticModels,
    ) -> Result<RequestRowReader, FamilyOpen> {
        Ok(RequestRowReader {
            derivation_extension: Default::default(),
            certified_providers: Default::default(),
            uncertified_providers: Default::default(),
            inventory_generation: None,
            inventory_clock: None,
            reader: self.reader.clone(),
            binding: self.binding,
        })
    }
}

pub use brokk_bifrost_resolution::model_catalog::*;

#[cfg(test)]
mod source_identity_properties {
    use super::*;
    use crate::analyzer::store::{AnalyzerStore, SemanticPackActiveReference};
    use rusqlite::Connection;

    #[test]
    fn catalog_source_identities_round_trip_through_active_rows() {
        use brokk_bifrost_store_api::declaration_candidates::SemanticPackActivationSourceKind as Activation;
        // Literal SQL spellings and expected kinds are the external contract;
        // identical digest/source pairs deliberately cannot disambiguate kinds.
        let cases = [
            (
                "installed",
                Activation::Installed,
                Some(DurablePackSourceKind::Installed),
            ),
            (
                "generated",
                Activation::Generated,
                Some(DurablePackSourceKind::Generated),
            ),
            (
                "pre_shipped",
                Activation::PreShipped,
                Some(DurablePackSourceKind::PreShipped),
            ),
            (
                "workspace_produced",
                Activation::WorkspaceProduced,
                Some(DurablePackSourceKind::WorkspaceProduced),
            ),
            ("embedded", Activation::Embedded, None),
            ("ephemeral_workspace", Activation::EphemeralWorkspace, None),
        ];
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sources.db");
        for (literal, activation, durable) in cases {
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            let source_kind = match durable {
                Some(kind) => {
                    assert_eq!(durable_activation_kind(activation), Some(kind));
                    CatalogPackSourceKind::from(kind)
                }
                None => CatalogPackSourceKind::from(match activation {
                    Activation::Embedded => SessionPackSourceKind::Embedded,
                    Activation::EphemeralWorkspace => SessionPackSourceKind::EphemeralWorkspace,
                    _ => unreachable!(),
                }),
            };
            let member = SemanticPackActiveReference {
                manifest_digest: "a".repeat(64),
                source_kind: activation,
                source_id: "same-source".into(),
                workspace_produced: matches!(
                    activation,
                    Activation::WorkspaceProduced | Activation::EphemeralWorkspace
                ),
            };
            store
                .replace_semantic_pack_active_set(std::slice::from_ref(&member))
                .unwrap();
            {
                let conn = Connection::open(&path).unwrap();
                let stored: String = conn
                    .query_row(
                        "SELECT source_kind FROM semantic_pack_active_members",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(stored, literal);
                assert_eq!(source_kind.as_str(), stored);
                assert_eq!(CatalogPackSourceKind::parse(&stored).unwrap(), source_kind);
                if let Some(kind) = durable {
                    assert_eq!(kind.as_str(), stored);
                    assert_eq!(DurablePackSourceKind::parse(&stored).unwrap(), kind);
                }
            }
            drop(store);
            let reopened = AnalyzerStore::open_persistent(&path).unwrap();
            assert_eq!(
                reopened
                    .semantic_pack_active_set()
                    .unwrap()
                    .unwrap()
                    .active_set
                    .members,
                vec![member]
            );
        }
    }
}

/// Reconstruct SQLite's decoding error only at a database boundary.
pub fn catalog_row_error(operation: &'static str, error: CatalogRowError) -> CatalogError {
    CatalogError::from(CatalogReadError::Row { operation, error })
}

pub fn catalog_value(value: rusqlite::types::Value) -> CatalogValue {
    match value {
        rusqlite::types::Value::Null => CatalogValue::Null,
        rusqlite::types::Value::Integer(value) => CatalogValue::Integer(value),
        rusqlite::types::Value::Real(value) => CatalogValue::Real(value),
        rusqlite::types::Value::Text(value) => CatalogValue::Text(value),
        rusqlite::types::Value::Blob(value) => CatalogValue::Blob(value),
    }
}

pub struct CatalogSqlParam<'a>(pub CatalogParam<'a>);
impl rusqlite::ToSql for CatalogSqlParam<'_> {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, ValueRef};
        Ok(ToSqlOutput::Borrowed(match self.0 {
            CatalogParam::Null => ValueRef::Null,
            CatalogParam::Integer(value) => ValueRef::Integer(value),
            CatalogParam::Real(value) => ValueRef::Real(value),
            CatalogParam::Text(value) => ValueRef::Text(value.as_bytes()),
            CatalogParam::Blob(value) => ValueRef::Blob(value),
        }))
    }
}

#[cfg(test)]
mod catalog_value_boundary_tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn sql_value_and_error_boundary_preserves_storage_classes_and_sources() {
        let connection = Connection::open_in_memory().unwrap();
        let inputs = [
            CatalogParam::Null,
            CatalogParam::Integer(i64::MAX),
            CatalogParam::Real(1.5),
            CatalogParam::Text("text"),
            CatalogParam::Blob(&[1, 2]),
        ];
        let mut query = connection.prepare("SELECT ?1 AS value").unwrap();
        for input in inputs {
            let values = query
                .query_row([CatalogSqlParam(input)], |row| {
                    Ok(OwnedCatalogRows {
                        columns: vec!["value".into()],
                        rows: vec![vec![catalog_value(row.get(0)?)]],
                    })
                })
                .unwrap();
            let row = values.iter().next().unwrap();
            let actual = row.get::<_, CatalogValue>(0).unwrap();
            let expected = match input {
                CatalogParam::Null => CatalogValue::Null,
                CatalogParam::Integer(v) => CatalogValue::Integer(v),
                CatalogParam::Real(v) => CatalogValue::Real(v),
                CatalogParam::Text(v) => CatalogValue::Text(v.to_owned()),
                CatalogParam::Blob(v) => CatalogValue::Blob(v.to_vec()),
            };
            assert_eq!(actual, expected);
            let read = row.get::<_, i32>("value");
            if let Err(error) = read {
                let CatalogError::Sqlite { source: actual, .. } =
                    catalog_row_error("boundary", error)
                else {
                    unreachable!()
                };
                let (expected_kind, expected_source) = query
                    .query_row([CatalogSqlParam(input)], |row| {
                        let value = row.get_ref(0)?;
                        Ok((
                            value.data_type(),
                            <i32 as rusqlite::types::FromSql>::column_result(value)
                                .unwrap_err()
                                .to_string(),
                        ))
                    })
                    .unwrap();
                let rusqlite::Error::FromSqlConversionFailure(index, kind, source) = actual else {
                    unreachable!()
                };
                assert_eq!(index, 0);
                assert_eq!(kind, expected_kind);
                assert_eq!(source.to_string(), expected_source);
                assert!(
                    source
                        .downcast_ref::<rusqlite::types::FromSqlError>()
                        .is_some()
                );
            }
        }
    }
}

/// Borrow a storage-neutral owned scalar for SQLite binding.
pub fn catalog_sql_value(value: &CatalogValue) -> CatalogSqlParam<'_> {
    CatalogSqlParam(match value {
        CatalogValue::Null => CatalogParam::Null,
        CatalogValue::Integer(n) => (*n).into(),
        CatalogValue::Real(n) => (*n).into(),
        CatalogValue::Text(s) => s.into(),
        CatalogValue::Blob(b) => b.into(),
    })
}
