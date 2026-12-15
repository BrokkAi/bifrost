//! Recorded Go selected reads for method family containment.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use rusqlite::params;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct MethodKey {
    pub mount: u32,
    pub key: u32,
}

#[cfg(test)]
mod tests {
    use super::super::super::sealed::Query;
    use super::GoContextHasSelectedTestFiles;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21386: incomplete Go ForTest variant can lack published test files"
    )]
    fn go_incomplete_workspace_test_variant_keeps_context_open() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TEMP TABLE selected_go_context_source_files(context_id INTEGER, source_role TEXT); CREATE TABLE go_package_instances(context_id INTEGER, provider_kind TEXT, for_test TEXT, complete INTEGER); INSERT INTO go_package_instances VALUES (1,'workspace','example.test/p',0),(2,'workspace','',0),(3,'module','example.test/p',0),(4,'workspace','example.test/p',1);").unwrap();
        let mut query = db.prepare(GoContextHasSelectedTestFiles::SQL).unwrap();
        for (context, expected) in [(1, true), (2, false), (3, false), (4, false)] {
            let actual: bool = query.query_row([context], |row| row.get(0)).unwrap();
            assert_eq!(actual, expected, "context {context}");
        }
    }
}
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct MethodIdentityKey {
    pub method: MethodKey,
    pub context: i64,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ProductionMountsKey {
    pub context: i64,
    pub mounts: Vec<u32>,
}

pub(crate) const GO_FAMILY_IDENTITY_SQL: &str = "SELECT DISTINCT callable.name,package.package_id,package.complete FROM temp.selected_resolution_mounts mount JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition' JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site JOIN main.source_go_callables callable ON callable.blob_id=bridge.blob_id AND callable.declaration_id=bridge.declaration_id AND callable.is_method=1 JOIN main.go_context_source_files file ON file.file_version_id=coalesce(mount.file_version_id,(SELECT file_version_id FROM temp.selected_go_transient_placements WHERE mount_ordinal=mount.mount_ordinal)) AND file.source_role='go' JOIN temp.selected_workspace_revisions revision ON revision.workspace_id=file.workspace_id AND revision.lang=file.lang AND revision.generation=file.generation AND file.valid_from<=revision.revision AND (file.valid_until IS NULL OR revision.revision<file.valid_until) AND file.publication_valid_from<=revision.revision AND (file.publication_valid_until IS NULL OR revision.revision<file.publication_valid_until) JOIN main.go_package_instances package ON package.package_id=file.package_id AND package.context_id=?3 AND package.for_test='' WHERE mount.mount_ordinal=?1";

selected_queries! {
    selection GoFamilyDeclaration {
        params: MethodKey, answer: Vec<(String, bool)>,
        sql: "SELECT DISTINCT callable.name,callable.is_method FROM temp.selected_resolution_mounts mount JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition' JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site JOIN main.source_go_callables callable ON callable.blob_id=bridge.blob_id AND callable.declaration_id=bridge.declaration_id WHERE mount.mount_ordinal=?1 UNION SELECT owner.member_name,1 FROM temp.selected_resolution_mounts mount JOIN main.resolution_member_owner_properties owner ON owner.blob_id=mount.blob_id AND owner.definition_semantic_key=?2 AND owner.member_kind='method' WHERE mount.mount_ordinal=?1",
        read: |statement: &mut rusqlite::Statement<'_>, p: &MethodKey| {
            Ok(statement.query_map(params![p.mount,p.key], |row| Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(String,bool)>| rows.iter().map(|(name,_)|name.len()+32).sum(),
        params_bytes: |_: &MethodKey| std::mem::size_of::<MethodKey>(),
        contract: |_: &MethodKey, _: &Vec<(String,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoFamilyIdentity {
        params: MethodIdentityKey, answer: Vec<(String,i64,bool)>,
        sql: GO_FAMILY_IDENTITY_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, p: &MethodIdentityKey| {
            Ok(statement.query_map(params![p.method.mount,p.method.key,p.context], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(String,i64,bool)>| rows.iter().map(|(name,_,_)|name.len()+32).sum(),
        params_bytes: |_: &MethodIdentityKey| std::mem::size_of::<MethodIdentityKey>(),
        contract: |_: &MethodIdentityKey, _: &Vec<(String,i64,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoFamilyProductionMounts {
        params: ProductionMountsKey, answer: Vec<u32>,
        sql: "SELECT DISTINCT mount.mount_ordinal FROM json_each(?2) input JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=input.value JOIN main.go_context_source_files file ON file.file_version_id=coalesce(mount.file_version_id,(SELECT file_version_id FROM temp.selected_go_transient_placements WHERE mount_ordinal=mount.mount_ordinal)) AND file.source_role='go' JOIN temp.selected_workspace_revisions revision ON revision.workspace_id=file.workspace_id AND revision.lang=file.lang AND revision.generation=file.generation AND file.valid_from<=revision.revision AND (file.valid_until IS NULL OR revision.revision<file.valid_until) AND file.publication_valid_from<=revision.revision AND (file.publication_valid_until IS NULL OR revision.revision<file.publication_valid_until) JOIN main.go_package_instances package ON package.package_id=file.package_id AND package.context_id=?1 AND package.for_test='' WHERE mount.semantic_language='go'",
        read: |statement: &mut rusqlite::Statement<'_>, key: &ProductionMountsKey| {
            let mounts = serde_json::to_string(&key.mounts).expect("mounts serialize");
            Ok(statement.query_map(params![key.context, mounts], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<u32>| rows.len() * std::mem::size_of::<u32>(),
        params_bytes: |key: &ProductionMountsKey| std::mem::size_of::<ProductionMountsKey>() + key.mounts.len() * std::mem::size_of::<u32>(),
        contract: |_: &ProductionMountsKey, _: &Vec<u32>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoContextHasSelectedTestFiles {
        params: i64, answer: bool,
        sql: "SELECT EXISTS(SELECT 1 FROM temp.selected_go_context_source_files WHERE context_id=?1 AND source_role IN ('test','xtest')) OR EXISTS(SELECT 1 FROM main.go_package_instances WHERE context_id=?1 AND provider_kind='workspace' AND for_test<>'' AND complete=0)",
        read: |statement: &mut rusqlite::Statement<'_>, context_id: &i64| Ok(statement.query_row(params![context_id], |row| row.get(0))?),
        bytes: |_: &bool| 1,
        params_bytes: |_: &i64| std::mem::size_of::<i64>(),
        contract: |_: &i64, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
}
