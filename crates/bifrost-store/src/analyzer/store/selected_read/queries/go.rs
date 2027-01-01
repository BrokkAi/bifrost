//! Recorded Go selected reads for method family containment.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use crate::analyzer::store::resolution_typed::go_members;
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeSet;

#[cfg(any(test, feature = "test-support"))]
thread_local! { static WORLD_STATEMENT_READS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) }; }
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn reset_go_world_statement_reads_for_test() {
    WORLD_STATEMENT_READS.with(|reads| reads.set((0, 0)));
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn go_world_statement_reads_for_test() -> (usize, usize) {
    WORLD_STATEMENT_READS.with(|reads| reads.get())
}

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
        "#21396: scoped production point reads exclude unrelated packages"
    )]
    fn go_production_point_reads_are_scoped_to_the_selected_mount() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY, file_version_id INTEGER); CREATE TEMP TABLE selected_resolution_scope_mounts(mount_ordinal INTEGER PRIMARY KEY); CREATE TEMP TABLE selected_go_transient_placements(mount_ordinal INTEGER, file_version_id INTEGER); CREATE TEMP TABLE selected_workspace_revisions(workspace_id TEXT, lang TEXT, generation INTEGER, revision INTEGER); CREATE TABLE workspace_file_versions(file_version_id INTEGER PRIMARY KEY, workspace_id TEXT, lang TEXT, generation INTEGER, input_kind TEXT, rel_path TEXT, valid_from INTEGER, valid_until INTEGER); CREATE TABLE go_package_files(package_id INTEGER, source_role TEXT, rel_path TEXT); CREATE TABLE go_package_instances(context_id INTEGER, package_id INTEGER PRIMARY KEY, for_test TEXT, complete INTEGER); CREATE TABLE go_context_publications(context_id INTEGER PRIMARY KEY, workspace_id TEXT, lang TEXT, generation INTEGER, valid_from INTEGER, valid_until INTEGER); INSERT INTO selected_resolution_mounts VALUES (1,10),(2,20),(3,30); INSERT INTO selected_resolution_scope_mounts VALUES (1),(3); INSERT INTO selected_workspace_revisions VALUES ('w','go',1,1); INSERT INTO workspace_file_versions VALUES (10,'w','go',1,'source','a/a.go',1,NULL),(20,'w','go',1,'source','z/z.go',1,NULL),(30,'w','go',1,'source','a/peer.go',1,NULL); INSERT INTO go_package_files VALUES (1,'go','a/a.go'),(2,'go','z/z.go'),(1,'go','a/peer.go'); INSERT INTO go_package_instances VALUES (1,1,'',1),(1,2,'',0); INSERT INTO go_context_publications VALUES (1,'w','go',1,1,NULL);").unwrap();
        let mut stmt = db.prepare(super::GoWorldProductionMount::SQL).unwrap();
        let healthy: Vec<(i64, String, i64, String, bool)> = stmt
            .query_map(rusqlite::params![1, 1], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(healthy, vec![(10, "go".into(), 1, String::new(), true)]);
        let excluded = stmt
            .query_map(rusqlite::params![2, 1], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            excluded.is_empty(),
            "an unselected broken package must not be examined"
        );
        let mut versions = db.prepare(super::GoWorldProductionVersion::SQL).unwrap();
        assert_eq!(
            versions
                .query_map([10], |row| row.get::<_, u32>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
            vec![1]
        );
        assert!(
            versions
                .query_map([20], |row| row.get::<_, u32>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: changed and new scoped overlays open test package coverage"
    )]
    fn go_unplaced_overlay_scope_distinguishes_proven_and_missing_files() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY, persisted_relative_path TEXT, workspace_id TEXT, generation INTEGER, storage_language TEXT, file_version_id INTEGER); CREATE TEMP TABLE selected_resolution_scope_mounts(mount_ordinal INTEGER PRIMARY KEY); CREATE TEMP TABLE selected_resolution_overlay_masks(storage_language TEXT, persisted_relative_path TEXT, masked_file_version_id INTEGER); CREATE TEMP TABLE selected_go_transient_placements(mount_ordinal INTEGER, file_version_id INTEGER); CREATE TABLE go_context_publications(context_id INTEGER PRIMARY KEY, workspace_id TEXT, generation INTEGER, lang TEXT); INSERT INTO go_context_publications VALUES (1,'w',1,'go'); INSERT INTO selected_resolution_mounts VALUES (1,'p/proven.go','w',1,'go',NULL),(2,'p/changed.go','w',1,'go',NULL),(3,'p/new.go','w',1,'go',NULL),(4,'p/omitted.go','w',1,'go',NULL); INSERT INTO selected_resolution_scope_mounts VALUES (1),(2),(3); INSERT INTO selected_resolution_overlay_masks VALUES ('go','p/proven.go',10),('go','p/changed.go',11),('go','p/omitted.go',12); INSERT INTO selected_go_transient_placements VALUES (1,10);").unwrap();
        let mut stmt = db.prepare(super::GoWorldUnplaced::SQL).unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(2)?, row.get::<_, Option<i64>>(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![("p/changed.go".into(), Some(11)), ("p/new.go".into(), None)]
        );
    }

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

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21422: reverse literal-owner reads isolate blobs and keyset-page every row"
    )]
    fn go_reverse_literal_owner_reads_isolate_blobs_and_page() {
        use super::{
            GoBlobAliasesPage, GoHasAliasOwnerForTypeId, GoParenthesizedParentTypes,
            GoTypeDeclarationOwnersForTypeId,
        };
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY, blob_id INTEGER);
             CREATE TABLE resolution_semantic_sites(blob_id INTEGER, semantic_key INTEGER, semantic_role TEXT, source_site INTEGER);
             CREATE TABLE source_native_declaration_bridges(blob_id INTEGER, declaration_id INTEGER, source_site INTEGER);
             CREATE TABLE source_go_type_declarations(blob_id INTEGER, declaration_id INTEGER, name TEXT, type_id INTEGER);
             CREATE TABLE source_go_types(blob_id INTEGER, type_id INTEGER, kind INTEGER, child1 INTEGER);
             CREATE TABLE source_go_type_children(blob_id INTEGER, type_id INTEGER, ordinal INTEGER, child_id INTEGER);
             CREATE TABLE source_go_aliases(blob_id INTEGER, declaration_id INTEGER, target_type_id INTEGER, name TEXT);
             CREATE INDEX source_go_type_declarations_fk_type_id ON source_go_type_declarations(type_id);
             CREATE INDEX source_go_type_children_fk_child_id ON source_go_type_children(child_id);
             CREATE INDEX source_go_aliases_fk_target_type_id ON source_go_aliases(target_type_id);
             INSERT INTO selected_resolution_mounts VALUES(1,7),(2,8);
             INSERT INTO source_go_types VALUES(7,1,12,NULL),(7,2,8,NULL),(7,3,8,NULL),(8,1,12,NULL),(8,2,8,NULL);
             INSERT INTO source_go_type_children VALUES(7,2,0,1),(7,3,0,2),(8,2,0,1);
             INSERT INTO source_go_type_declarations VALUES(7,10,'D10',1),(7,11,'D11',1),(7,12,'D12',2),(7,13,'D13',3),(8,10,'X10',1),(8,11,'X11',2);
             INSERT INTO source_native_declaration_bridges VALUES(7,10,10),(7,11,11),(7,12,12),(7,13,13),(8,10,10),(8,11,11);
             INSERT INTO resolution_semantic_sites VALUES(7,1010,'definition',10),(7,1011,'definition',11),(7,1012,'definition',12),(7,1013,'definition',13),(8,2010,'definition',10),(8,2011,'definition',11);
             INSERT INTO source_go_aliases VALUES(7,20,1,'A'),(7,21,2,'B'),(7,22,NULL,'N'),(8,20,1,'X');",
        )
        .unwrap();
        let owners = |mount, after, limit| {
            db.prepare(GoTypeDeclarationOwnersForTypeId::SQL)
                .unwrap()
                .query_map(rusqlite::params![mount, 1, after, limit], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Option<u32>>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(owners(1, -1, 1), vec![(10, Some(1010))]);
        assert_eq!(owners(1, 10, 1), vec![(11, Some(1011))]);
        assert_eq!(owners(2, -1, 64), vec![(10, Some(2010))]);
        let parents = |mount| {
            db.prepare(GoParenthesizedParentTypes::SQL)
                .unwrap()
                .query_map(rusqlite::params![mount, 1, -1, -1, 64], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(parents(1), vec![(2, 8)]);
        assert_eq!(parents(2), vec![(2, 8)]);
        for (mount, type_id, expected) in [(1, 1, true), (1, 3, false), (2, 1, true)] {
            let actual = db
                .prepare(GoHasAliasOwnerForTypeId::SQL)
                .unwrap()
                .query_row(rusqlite::params![mount, type_id], |row| {
                    row.get::<_, bool>(0)
                })
                .unwrap();
            assert_eq!(actual, expected);
        }
        let aliases = |after, limit| {
            db.prepare(GoBlobAliasesPage::SQL)
                .unwrap()
                .query_map(rusqlite::params![1, after, limit], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<u32>>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(
            aliases(-1, 2),
            vec![
                (20, "A".into(), Some(1), None),
                (21, "B".into(), Some(2), None)
            ]
        );
        assert_eq!(aliases(21, 2), vec![(22, "N".into(), None, None)]);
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

pub(crate) const GO_WORLD_UNPLACED_SQL: &str = "SELECT mount.workspace_id, mount.generation, mount.persisted_relative_path, mask.masked_file_version_id FROM temp.selected_resolution_mounts mount JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal LEFT JOIN temp.selected_resolution_overlay_masks mask ON mask.storage_language=mount.storage_language AND mask.persisted_relative_path=mount.persisted_relative_path WHERE mount.storage_language='go' AND mount.file_version_id IS NULL AND NOT EXISTS(SELECT 1 FROM temp.selected_go_transient_placements placed WHERE placed.mount_ordinal=mount.mount_ordinal) ORDER BY mount.workspace_id, mount.generation, mount.persisted_relative_path LIMIT 65537";
pub(crate) const GO_WORLD_PACKAGE_POINT_SQL: &str = "SELECT tool_import_path,for_test,provider_kind FROM main.go_package_instances WHERE context_id=?1 AND package_id=?2";
pub(crate) const GO_WORLD_ANCHOR_POINT_SQL: &str = "SELECT package_id,provider_kind FROM main.go_package_instances WHERE context_id=?1 AND for_test='' AND tool_import_path=?2 LIMIT 2";
pub(crate) const GO_WORLD_TEST_ROOTS_SQL: &str = "SELECT package_id FROM main.go_package_instances WHERE context_id=?1 AND for_test=?2 ORDER BY package_id LIMIT 65537";
pub(crate) const GO_WORLD_PACKAGE_DETAILS_SQL: &str = "SELECT package_id,tool_import_path,for_test,package_name,provider_kind,provider_provenance,complete FROM main.go_package_instances WHERE context_id=?1 AND package_id=?2";
pub(crate) const GO_WORLD_PRODUCTION_VERSION_SQL: &str = "SELECT mount.mount_ordinal FROM temp.selected_resolution_mounts mount JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal WHERE mount.file_version_id=?1 UNION ALL SELECT mount.mount_ordinal FROM temp.selected_go_transient_placements transient JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=transient.mount_ordinal JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal WHERE transient.file_version_id=?1 AND mount.file_version_id IS NULL LIMIT 257";
pub(crate) const GO_WORLD_PRODUCTION_MOUNT_SQL: &str = "SELECT versions.file_version_id,source.source_role,package.package_id,package.for_test,package.complete FROM temp.selected_resolution_mounts mount JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal CROSS JOIN main.workspace_file_versions versions ON versions.file_version_id=coalesce(mount.file_version_id,(SELECT file_version_id FROM temp.selected_go_transient_placements WHERE mount_ordinal=mount.mount_ordinal)) AND versions.input_kind='source' CROSS JOIN temp.selected_workspace_revisions probe ON probe.workspace_id=versions.workspace_id AND probe.lang=versions.lang AND probe.generation=versions.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until) CROSS JOIN main.go_package_files source ON source.rel_path=versions.rel_path CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=?2 CROSS JOIN main.go_context_publications publication ON publication.context_id=package.context_id AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang AND versions.generation=publication.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until) WHERE mount.mount_ordinal=?1 AND probe.lang='go' LIMIT 257";
pub(crate) const GO_WORLD_MEMBERS_SQL: &str = "SELECT coalesce(mount.mount_ordinal,overlay.mount_ordinal),source.file_version_id,source.source_role,source.rel_path FROM temp.selected_go_context_source_files source LEFT JOIN temp.selected_resolution_mounts mount ON mount.file_version_id=source.file_version_id AND mount.semantic_language='go' AND EXISTS(SELECT 1 FROM temp.selected_resolution_scope_mounts scope WHERE scope.mount_ordinal=mount.mount_ordinal) LEFT JOIN temp.selected_go_transient_placements overlay ON overlay.file_version_id=source.file_version_id AND EXISTS(SELECT 1 FROM temp.selected_resolution_scope_mounts scope WHERE scope.mount_ordinal=overlay.mount_ordinal) WHERE source.context_id=?1 AND source.package_id=?2 AND source.source_role<>'ignored' ORDER BY source.file_version_id,source.source_role LIMIT 65537";
pub(crate) const GO_WORLD_IMPORTS_SQL: &str = "SELECT source_spelling,import_role,target_package_id,complete FROM main.go_package_imports WHERE context_id=?1 AND importer_package_id=?2 ORDER BY import_role,source_spelling LIMIT 65537";

// Shared by the static selected Go queries and the runtime hierarchy SQL.
macro_rules! go_head_depth {
    () => {
        "32"
    };
}
pub(crate) use go_head_depth;
macro_rules! go_unary_wrapper_kinds {
    () => {
        "1,7"
    };
}
macro_rules! go_element_wrapper_kinds {
    () => {
        "8,9,10"
    };
}
macro_rules! go_head_truncated {
    () => {
        concat!(
            "head.depth>=",
            go_head_depth!(),
            " AND ty.kind IN (",
            go_unary_wrapper_kinds!(),
            ",",
            go_element_wrapper_kinds!(),
            ")"
        )
    };
}
macro_rules! go_head_single_child {
    ($children:literal) => { concat!("NOT EXISTS (\n    SELECT 1 FROM ", $children, " sibling\n    WHERE sibling.blob_id=wrapper.blob_id AND sibling.type_id=wrapper.type_id AND sibling.ordinal=1)") };
}
pub(crate) use go_head_single_child;
macro_rules! go_shared_type_head {
    ($leading:literal, $seed:literal, $columns:literal, $seed_extra:literal, $value_extra:literal, $generic_col:literal, $generic_seed:literal, $generic_child:literal, $generic_element:literal, $join:literal, $types:literal, $children:literal, $single:expr) => {
        concat!("WITH RECURSIVE ", $leading, "input(blob_id,type_id,depth", $columns, ") AS (", $seed, "),\n",
            "head(blob_id,type_id,depth,pointer_hops", $columns, $generic_col, ") AS (\n",
            "  SELECT input.blob_id,input.type_id,input.depth,0", $seed_extra, $generic_seed, " FROM input\n  UNION ALL\n",
            "  SELECT head.blob_id,child.child1,head.depth+1,\n         head.pointer_hops+(child.kind=1)", $value_extra, $generic_child,
            " FROM head\n  ", $join, " ", $types, " child ON child.blob_id=head.blob_id AND child.type_id=head.type_id\n",
            "  WHERE child.kind IN (", go_unary_wrapper_kinds!(), ") AND child.child1 IS NOT NULL AND head.depth<", go_head_depth!(), "\n  UNION ALL\n",
            "  SELECT head.blob_id,element.child_id,head.depth+1,head.pointer_hops", $value_extra, $generic_element,
            " FROM head\n  ", $join, " ", $types, " wrapper ON wrapper.blob_id=head.blob_id AND wrapper.type_id=head.type_id\n   AND wrapper.kind IN (", go_element_wrapper_kinds!(), ")\n",
            "  ", $join, " ", $children, " element ON element.blob_id=wrapper.blob_id\n   AND element.type_id=wrapper.type_id AND element.ordinal=0\n",
            "  WHERE head.depth<", go_head_depth!(), " AND ", $single, "\n)")
    };
}
pub(crate) use go_element_wrapper_kinds;
pub(crate) use go_shared_type_head;
pub(crate) use go_unary_wrapper_kinds;
macro_rules! go_source_type_head_cte {
    ($seed:literal, $suffix:expr) => {
        concat!(
            go_shared_type_head!(
                "",
                $seed,
                ",declaration_id",
                ",input.declaration_id",
                ",head.declaration_id",
                ",generic",
                ",0",
                ",head.generic+(child.kind=7)",
                ",head.generic",
                "JOIN",
                "main.source_go_types",
                "main.source_go_type_children",
                go_head_single_child!("main.source_go_type_children")
            ),
            " ",
            $suffix
        )
    };
}
macro_rules! go_named_reference_sql {
    ($start:literal, $from:literal, $blob:literal) => { concat!($start,
        " SELECT type.occurrence_id,COALESCE(terminal.name,first.name) AS name,type.blob_id ", $from,
        " LEFT JOIN main.source_go_type_names first ON first.blob_id=type.blob_id AND first.type_id=type.type_id AND first.ordinal=0",
        " LEFT JOIN main.source_go_type_names terminal ON terminal.blob_id=type.blob_id AND terminal.type_id=type.type_id AND terminal.ordinal=1 WHERE type.kind=0), span AS (",
        "SELECT ", $blob, " AS blob_id,CAST(json_extract(arena.spans,'$['||named.occurrence_id||'][0]') AS INTEGER) AS start_byte,CAST(json_extract(arena.spans,'$['||named.occurrence_id||'][1]') AS INTEGER) AS end_byte,named.name ",
        "FROM named JOIN main.source_occurrence_arenas arena ON arena.blob_id=", $blob, " WHERE named.occurrence_id>=0 AND json_extract(arena.spans,'$['||named.occurrence_id||'][0]') IS NOT NULL AND json_extract(arena.spans,'$['||named.occurrence_id||'][1]') IS NOT NULL) ",
        "SELECT DISTINCT site.site FROM span JOIN main.resolution_sites site ON site.blob_id=span.blob_id AND site.role=0 AND site.start_byte>=span.start_byte AND site.end_byte=span.end_byte ",
        "JOIN main.resolution_paths path INDEXED BY resolution_paths_forward ON path.blob_id=site.blob_id AND path.start_node=site.site ",
        "JOIN main.resolution_identities identity ON identity.id=CASE WHEN path.end_node=-1 THEN path.root_terminal ELSE path.end_lead_identity END AND identity.spelling=span.name ORDER BY site.site") };
}
pub(crate) use go_named_reference_sql;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoUnderlyingReferenceKey {
    pub mount: u32,
    pub type_id: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoUnderlyingReferenceKeysKey {
    pub mount: u32,
    pub identity_id: i64,
    pub after_key: i64,
    pub limit: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoUnderlyingOwnersKey {
    pub mount: u32,
    pub reference: u32,
    pub after_slot: i64,
    pub after_definition: i64,
    pub limit: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoTypeParentsKey {
    pub mount: u32,
    pub type_id: i64,
    pub after_type_id: i64,
    pub after_ordinal: i64,
    pub limit: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoDeclarationOwnersKey {
    pub mount: u32,
    pub type_id: i64,
    pub after_declaration: i64,
    pub limit: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoBlobAliasesKey {
    pub mount: u32,
    pub after_declaration: i64,
    pub limit: i64,
}

pub(crate) const GO_ANONYMOUS_STRUCT_TYPE_ID_SQL: &str = "SELECT target.declaration_id,target.type_id FROM temp.selected_resolution_mounts mount JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2 AND semantic.semantic_role='definition' JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site JOIN main.source_declarations declaration ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id AND declaration.name_occurrence_id IS NULL JOIN main.source_go_type_declarations target ON target.blob_id=bridge.blob_id AND target.declaration_id=bridge.declaration_id JOIN main.source_go_types ty ON ty.blob_id=target.blob_id AND ty.type_id=target.type_id AND ty.kind=12 WHERE mount.mount_ordinal=?1";

pub(crate) const GO_ALIAS_TARGET_SHAPE_SQL: &str = go_source_type_head_cte!(
    "SELECT mount.blob_id,?2,0,0 FROM temp.selected_resolution_mounts mount WHERE mount.mount_ordinal=?1",
    concat!(
        "SELECT COALESCE(max(head.pointer_hops),0),COALESCE(max(head.generic),0),(SELECT t.kind FROM head h LEFT JOIN main.source_go_types t ON t.blob_id=h.blob_id AND t.type_id=h.type_id WHERE h.depth=(SELECT max(depth) FROM head)),COALESCE(max(",
        go_head_truncated!(),
        "),0),COALESCE(max(ty.type_id IS NULL OR (ty.kind IN (1,7) AND ty.child1 IS NULL) OR (ty.kind=8 AND (SELECT count(*) FROM main.source_go_type_children c WHERE c.blob_id=ty.blob_id AND c.type_id=ty.type_id)<>1) OR ty.kind IN (9,10,11)),1) FROM head LEFT JOIN main.source_go_types ty ON ty.blob_id=head.blob_id AND ty.type_id=head.type_id"
    )
);

pub(crate) const GO_UNDERLYING_REFERENCE_KEYS_SQL: &str = "SELECT reference.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_reference_lookup_identities reference INDEXED BY resolution_reference_lookup_identities_identity ON reference.identity_id=?2 AND reference.blob_id=mount.blob_id AND reference.semantic_key>?3 WHERE mount.mount_ordinal=?1 ORDER BY reference.semantic_key LIMIT ?4";

pub(crate) const GO_UNDERLYING_OWNERS_FOR_REFERENCE_SQL: &str = "SELECT projection.output_slot,underlying.definition,EXISTS(SELECT 1 FROM main.resolution_declared_type_arguments args WHERE args.blob_id=projection.blob_id AND args.owner_slot=projection.output_slot) FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_binding_projections projection ON projection.blob_id=mount.blob_id AND projection.reference=?2 CROSS JOIN main.resolution_underlying_types underlying INDEXED BY resolution_underlying_types_slot ON underlying.blob_id=projection.blob_id AND underlying.slot=projection.output_slot WHERE mount.mount_ordinal=?1 AND projection.output_slot>=?3 AND (projection.output_slot,underlying.definition)>(?3,?4) ORDER BY projection.output_slot,underlying.definition LIMIT ?5";

pub(crate) const GO_PARENTHESIZED_PARENT_TYPES_SQL: &str = "SELECT child.type_id,parent.kind,child.ordinal,EXISTS(SELECT 1 FROM main.source_go_type_children other WHERE other.blob_id=child.blob_id AND other.type_id=child.type_id AND other.ordinal<>0) FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_go_type_children child INDEXED BY source_go_type_children_fk_child_id ON child.child_id=?2 AND child.blob_id=mount.blob_id AND child.type_id>=?3 JOIN main.source_go_types parent ON parent.blob_id=child.blob_id AND parent.type_id=child.type_id WHERE mount.mount_ordinal=?1 AND (child.type_id,child.ordinal)>(?3,?4) ORDER BY child.type_id,child.ordinal LIMIT ?5";

pub(crate) const GO_TYPE_DECLARATION_OWNERS_FOR_TYPE_ID_SQL: &str = "SELECT decl.declaration_id,semantic.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_go_type_declarations decl INDEXED BY source_go_type_declarations_fk_type_id ON decl.type_id=?2 AND decl.blob_id=mount.blob_id AND decl.declaration_id>?3 LEFT JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=decl.blob_id AND bridge.declaration_id=decl.declaration_id LEFT JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.mount_ordinal=?1 ORDER BY decl.declaration_id LIMIT ?4";

pub(crate) const GO_HAS_ALIAS_OWNER_FOR_TYPE_ID_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_go_aliases alias INDEXED BY source_go_aliases_fk_target_type_id ON alias.target_type_id=?2 AND alias.blob_id=mount.blob_id WHERE mount.mount_ordinal=?1)";

pub(crate) const GO_HAS_LOCAL_ALIAS_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_declarations declaration ON declaration.blob_id=mount.blob_id WHERE mount.mount_ordinal=?1 AND declaration.lexical_kind='block_local_item')";
pub(crate) const GO_HAS_NON_FILE_TYPE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id WHERE mount.mount_ordinal=?1 AND declaration.file_scope=0)";
pub(crate) const GO_BLOB_ALIASES_PAGE_SQL: &str = "SELECT alias.declaration_id,alias.name,alias.target_type_id,semantic.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.source_go_aliases alias ON alias.blob_id=mount.blob_id AND alias.declaration_id>?2 LEFT JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=alias.blob_id AND bridge.declaration_id=alias.declaration_id LEFT JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.mount_ordinal=?1 ORDER BY alias.declaration_id LIMIT ?3";

type GoAliasSourceTypeRow = Option<(i64, Option<i64>, Option<i64>, bool, Option<String>)>;

selected_queries! {
    selection GoCandidateParticipation {
        params: (Vec<u32>, i64, i64), answer: Vec<bool>,
        sql: go_members::SOURCE_PARTICIPATION,
        read: |statement: &mut rusqlite::Statement<'_>, (mounts, context, revision): &(Vec<u32>, i64, i64)| {
            let requests = serde_json::to_string(mounts).expect("mount ordinals serialize");
            let mut rows = statement.query(params![requests, context, revision])?;
            // Missing or stale facts yield no participating row. As for deferred
            // members, an explicit ignored membership wins regardless of row order.
            let mut selected = vec![None; mounts.len()];
            while let Some(row) = rows.next()? {
                if let Some((index, role)) = go_members::participation_row(row)? {
                    selected[index] = Some(selected[index] != Some(false) && role != "ignored");
                }
            }
            Ok(selected.into_iter().map(Option::unwrap_or_default).collect())
        },
        bytes: |rows: &Vec<bool>| rows.len(),
        params_bytes: |key: &(Vec<u32>, i64, i64)| key.0.len() * 4 + 16,
        contract: |_: &(Vec<u32>, i64, i64), _: &Vec<bool>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoDotImportTargets {
        params: (i64, i64, String, String), answer: BTreeSet<(u32, bool)>,
        sql: crate::analyzer::store::resolution_operation::go_context::DOT_IMPORT_TARGET_MOUNTS,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64, i64, String, String)| {
            Ok(statement.query_map(params![key.0, key.1, key.2, key.3], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?.collect::<rusqlite::Result<BTreeSet<_>>>()?)
        },
        bytes: |rows: &BTreeSet<(u32, bool)>| rows.len() * std::mem::size_of::<(u32, bool)>(),
        params_bytes: |key: &(i64, i64, String, String)| 16 + key.2.len() + key.3.len(),
        contract: |_: &(i64, i64, String, String), _: &BTreeSet<(u32, bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoTransientPlacement {
        params: u32, answer: Option<i64>,
        sql: crate::analyzer::store::resolution_operation::go_context::TRANSIENT_PLACEMENT,
        read: |statement: &mut rusqlite::Statement<'_>, mount: &u32| Ok(statement.query_row([mount], |row| row.get(0)).optional()?),
        bytes: |_: &Option<i64>| 16,
        params_bytes: |_: &u32| 4,
        contract: |_: &u32, _: &Option<i64>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }

    selection GoAliasSourceTypeNode {
        params: GoUnderlyingReferenceKey, answer: GoAliasSourceTypeRow,
        sql: "SELECT ty.kind,ty.child1,(SELECT child.child_id FROM main.source_go_type_children child WHERE child.blob_id=ty.blob_id AND child.type_id=ty.type_id AND child.ordinal=0),EXISTS(SELECT 1 FROM main.source_go_type_children child WHERE child.blob_id=ty.blob_id AND child.type_id=ty.type_id AND child.ordinal>0),(SELECT name.name FROM main.source_go_type_names name WHERE name.blob_id=ty.blob_id AND name.type_id=ty.type_id ORDER BY name.ordinal DESC LIMIT 1) FROM temp.selected_resolution_mounts mount JOIN main.source_go_types ty ON ty.blob_id=mount.blob_id AND ty.type_id=?2 WHERE mount.mount_ordinal=?1",
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoUnderlyingReferenceKey| {
            use rusqlite::OptionalExtension;
            Ok(statement.query_row(params![key.mount,key.type_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).optional()?)
        },
        bytes: |row: &GoAliasSourceTypeRow| row.as_ref().and_then(|r| r.4.as_ref()).map_or(40, |name| 40+name.len()),
        params_bytes: |_: &GoUnderlyingReferenceKey| std::mem::size_of::<GoUnderlyingReferenceKey>(),
        contract: |_: &GoUnderlyingReferenceKey, _: &GoAliasSourceTypeRow| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoAliasTargetShape {
        params: GoUnderlyingReferenceKey, answer: (i64, i64, Option<i64>, bool, bool),
        sql: GO_ALIAS_TARGET_SHAPE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoUnderlyingReferenceKey| Ok(statement.query_row(params![key.mount,key.type_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))?),
        bytes: |_: &(i64,i64,Option<i64>,bool,bool)| 32, params_bytes: |_: &GoUnderlyingReferenceKey| std::mem::size_of::<GoUnderlyingReferenceKey>(),
        contract: |_: &GoUnderlyingReferenceKey, _: &(i64,i64,Option<i64>,bool,bool)| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoAnonymousStructTypeId {
        params: MethodKey, answer: Option<(i64, i64)>,
        sql: GO_ANONYMOUS_STRUCT_TYPE_ID_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &MethodKey| Ok(statement.query_row(params![key.mount,key.key], |row| Ok((row.get(0)?,row.get(1)?))).optional()?),
        bytes: |_: &Option<(i64,i64)>| 16, params_bytes: |_: &MethodKey| std::mem::size_of::<MethodKey>(),
        contract: |_: &MethodKey, _: &Option<(i64,i64)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoUnderlyingReferenceKeys {
        params: GoUnderlyingReferenceKeysKey, answer: Vec<u32>,
        sql: GO_UNDERLYING_REFERENCE_KEYS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoUnderlyingReferenceKeysKey| Ok(statement.query_map(params![key.mount,key.identity_id,key.after_key,key.limit], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<u32>| rows.len()*4,
        params_bytes: |_: &GoUnderlyingReferenceKeysKey| std::mem::size_of::<GoUnderlyingReferenceKeysKey>(),
        contract: |_: &GoUnderlyingReferenceKeysKey, _: &Vec<u32>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoUnderlyingOwnersForReference {
        params: GoUnderlyingOwnersKey, answer: Vec<(u32, u32, bool)>,
        sql: GO_UNDERLYING_OWNERS_FOR_REFERENCE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoUnderlyingOwnersKey| Ok(statement.query_map(params![key.mount,key.reference,key.after_slot,key.after_definition,key.limit], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(u32,u32,bool)>| rows.len()*16,
        params_bytes: |_: &GoUnderlyingOwnersKey| std::mem::size_of::<GoUnderlyingOwnersKey>(),
        contract: |_: &GoUnderlyingOwnersKey, _: &Vec<(u32,u32,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoParenthesizedParentTypes {
        params: GoTypeParentsKey, answer: Vec<(i64, i64, i64, bool)>,
        sql: GO_PARENTHESIZED_PARENT_TYPES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoTypeParentsKey| Ok(statement.query_map(params![key.mount,key.type_id,key.after_type_id,key.after_ordinal,key.limit], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,i64,i64,bool)>| rows.len()*32,
        params_bytes: |_: &GoTypeParentsKey| std::mem::size_of::<GoTypeParentsKey>(),
        contract: |_: &GoTypeParentsKey, _: &Vec<(i64,i64,i64,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoTypeDeclarationOwnersForTypeId {
        params: GoDeclarationOwnersKey, answer: Vec<(i64, Option<u32>)>,
        sql: GO_TYPE_DECLARATION_OWNERS_FOR_TYPE_ID_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoDeclarationOwnersKey| Ok(statement.query_map(params![key.mount,key.type_id,key.after_declaration,key.limit], |row| Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,Option<u32>)>| rows.len()*16,
        params_bytes: |_: &GoDeclarationOwnersKey| std::mem::size_of::<GoDeclarationOwnersKey>(),
        contract: |_: &GoDeclarationOwnersKey, _: &Vec<(i64,Option<u32>)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoHasAliasOwnerForTypeId {
        params: GoUnderlyingReferenceKey, answer: bool,
        sql: GO_HAS_ALIAS_OWNER_FOR_TYPE_ID_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoUnderlyingReferenceKey| Ok(statement.query_row(params![key.mount,key.type_id], |row| row.get(0))?),
        bytes: |_: &bool| 1, params_bytes: |_: &GoUnderlyingReferenceKey| std::mem::size_of::<GoUnderlyingReferenceKey>(),
        contract: |_: &GoUnderlyingReferenceKey, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoHasLocalAlias {
        params: u32, answer: bool,
        sql: GO_HAS_LOCAL_ALIAS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, mount: &u32| Ok(statement.query_row([mount], |row| row.get(0))?),
        bytes: |_: &bool| 1, params_bytes: |_: &u32| 4,
        contract: |_: &u32, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoHasNonFileType {
        params: u32, answer: bool,
        sql: GO_HAS_NON_FILE_TYPE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, mount: &u32| Ok(statement.query_row([mount], |row| row.get(0))?),
        bytes: |_: &bool| 1, params_bytes: |_: &u32| 4,
        contract: |_: &u32, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoBlobAliasesPage {
        params: GoBlobAliasesKey, answer: Vec<(i64, String, Option<i64>, Option<u32>)>,
        sql: GO_BLOB_ALIASES_PAGE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoBlobAliasesKey| Ok(statement.query_map(params![key.mount,key.after_declaration,key.limit], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String,Option<i64>,Option<u32>)>| rows.iter().map(|(_,name,_,_)|name.len()+32).sum(),
        params_bytes: |_: &GoBlobAliasesKey| std::mem::size_of::<GoBlobAliasesKey>(),
        contract: |_: &GoBlobAliasesKey, _: &Vec<(i64,String,Option<i64>,Option<u32>)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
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
    selection GoWorldUnplaced {
        params: (), answer: Vec<(String,i64,String,Option<i64>)>,
        sql: GO_WORLD_UNPLACED_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, _: &()| {
            #[cfg(any(test, feature = "test-support"))]
            WORLD_STATEMENT_READS.with(|reads| { let (unplaced, members) = reads.get(); reads.set((unplaced + 1, members)); });
            Ok(statement.query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(String,i64,String,Option<i64>)>| rows.iter().map(|(workspace,_,path,_)|workspace.len()+path.len()+24).sum(),
        params_bytes: |_: &()| 0,
        contract: |_: &(), _: &Vec<(String,i64,String,Option<i64>)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoWorldPackagePoint {
        params: (i64,i64), answer: Vec<(String,String,String)>,
        sql: GO_WORLD_PACKAGE_POINT_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,i64)| Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(String,String,String)>| rows.iter().map(|(a,b,c)|a.len()+b.len()+c.len()+32).sum(),
        params_bytes: |_: &(i64,i64)| std::mem::size_of::<(i64,i64)>(),
        contract: |_: &(i64,i64), _: &Vec<(String,String,String)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldAnchorPoint {
        params: (i64,String), answer: Vec<(i64,String)>,
        sql: GO_WORLD_ANCHOR_POINT_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,String)| Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String)>| rows.iter().map(|(_,kind)|kind.len()+16).sum(),
        params_bytes: |key: &(i64,String)| std::mem::size_of::<(i64,String)>()+key.1.len(),
        contract: |_: &(i64,String), _: &Vec<(i64,String)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldTestRoots {
        params: (i64,String), answer: Vec<i64>,
        sql: GO_WORLD_TEST_ROOTS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,String)| Ok(statement.query_map(params![key.0,key.1], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<i64>| rows.len()*8,
        params_bytes: |key: &(i64,String)| std::mem::size_of::<(i64,String)>()+key.1.len(),
        contract: |_: &(i64,String), _: &Vec<i64>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldPackageDetails {
        params: (i64,i64), answer: Vec<(i64,String,String,String,String,String,bool)>,
        sql: GO_WORLD_PACKAGE_DETAILS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,i64)| Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String,String,String,String,String,bool)>| rows.iter().map(|(_,path,test,name,kind,provenance,_)|path.len()+test.len()+name.len()+kind.len()+provenance.len()+64).sum(),
        params_bytes: |_: &(i64,i64)| std::mem::size_of::<(i64,i64)>(),
        contract: |_: &(i64,i64), _: &Vec<(i64,String,String,String,String,String,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldProductionVersion {
        params: i64, answer: Vec<u32>,
        sql: GO_WORLD_PRODUCTION_VERSION_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, version: &i64| Ok(statement.query_map([version], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<u32>| rows.len()*4,
        params_bytes: |_: &i64| std::mem::size_of::<i64>(),
        contract: |_: &i64, _: &Vec<u32>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldProductionMount {
        params: (u32,i64), answer: Vec<(i64,String,i64,String,bool)>,
        sql: GO_WORLD_PRODUCTION_MOUNT_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(u32,i64)| Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String,i64,String,bool)>| rows.iter().map(|(_,role,_,test,_)|role.len()+test.len()+40).sum(),
        params_bytes: |_: &(u32,i64)| std::mem::size_of::<(u32,i64)>(),
        contract: |_: &(u32,i64), _: &Vec<(i64,String,i64,String,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldMembers {
        params: (i64,i64), answer: Vec<(Option<u32>,i64,String,String)>,
        sql: GO_WORLD_MEMBERS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,i64)| {
            #[cfg(any(test, feature = "test-support"))]
            WORLD_STATEMENT_READS.with(|reads| { let (unplaced, members) = reads.get(); reads.set((unplaced, members + 1)); });
            Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(Option<u32>,i64,String,String)>| rows.iter().map(|(_,_,role,path)|role.len()+path.len()+32).sum(),
        params_bytes: |_: &(i64,i64)| std::mem::size_of::<(i64,i64)>(),
        contract: |_: &(i64,i64), _: &Vec<(Option<u32>,i64,String,String)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoWorldImports {
        params: (i64,i64), answer: Vec<(String,String,Option<i64>,bool)>,
        sql: GO_WORLD_IMPORTS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,i64)| {
            Ok(statement.query_map(params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(String,String,Option<i64>,bool)>| rows.iter().map(|(spelling,role,_,_)|spelling.len()+role.len()+32).sum(),
        params_bytes: |_: &(i64,i64)| std::mem::size_of::<(i64,i64)>(),
        contract: |_: &(i64,i64), _: &Vec<(String,String,Option<i64>,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoOutsideBuildMentions {
        params: GoRenameParams, answer: GoRenameRows,
        sql: crate::analyzer::store::resolution_operation::go_outside_build::GO_OUTSIDE_BUILD_MENTIONS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoRenameParams| {
            let format = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(Language::Go);
            let mut rows = statement.query(params![
                key.0, key.1, key.2, key.3, key.4, key.5, key.6, key.7,
                key.8.0, key.9, key.10, key.11, format.facts_version, format.witness, key.8.1, key.8.2,
            ])?;
            let mut paths = Vec::new();
            let mut publications = Vec::new();
            while let Some(row) = rows.next()? {
                if let Some(path) = row.get::<_, Option<String>>(0)? {
                    paths.push(path);
                } else {
                    publications.push(crate::analyzer::store::GoContextIdentity {
                        revision: key.2,
                        selection_id: row.get(1)?,
                        context_id: row.get(2)?,
                        publication_digest: row.get(3)?,
                    });
                }
            }
            Ok((paths, publications))
        },
        bytes: |(paths, publications): &GoRenameRows| std::mem::size_of::<GoRenameRows>()
            + paths.capacity() * std::mem::size_of::<String>() + paths.iter().map(String::capacity).sum::<usize>()
            + publications.capacity() * std::mem::size_of::<crate::analyzer::store::GoContextIdentity>(),
        params_bytes: |key: &GoRenameParams| std::mem::size_of::<GoRenameParams>() + key.0.capacity() + key.5.capacity() + key.6.capacity() + key.7.capacity() + key.10.capacity() + key.11.capacity(),
        contract: |_: &GoRenameParams, _: &GoRenameRows| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
}

type GoRenameParams = (
    String,
    i64,
    i64,
    [u8; 32],
    [u8; 32],
    String,
    String,
    String,
    (bool, bool, bool),
    bool,
    String,
    String,
);
type GoRenameRows = (Vec<String>, Vec<crate::analyzer::store::GoContextIdentity>);
