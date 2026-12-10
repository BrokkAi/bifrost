//! Source state for the non-Rust seed tests, built through the store's own
//! publication entry points where the store crate can run them, plus readers
//! that render what the selected-at-revision readers see without surrogate ids,
//! so the rows of a source revision and of its seeded copy compare equal.
//!
//! - JVM: `sync_workspace_inputs_for_workspace` then
//!   `reconcile_jvm_package_context`: fully real.
//! - Go: real source inventory publication (`publish_go_source_context`) of a
//!   selected revision. The store crate has no Go parser, so the package rows,
//!   a module row and an import are added to the published context with SQL.
//! - C#: real revisions, file versions and decisions; the compilation set rows
//!   are written with SQL because the C# language support is registered by the
//!   analysis crate, which the store crate cannot depend on.
//! - Dependency evidence: written with SQL into the sets the selection names.

use rusqlite::params;

use super::super::super::{
    AnalyzerStore, WorkspaceConfigurationInput, WorkspaceFileRow, WorkspaceId, WorkspaceSnapshotId,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_store_api::blob_declaration::FileVersionDecision;
use git2::{ObjectType, Oid};

fn oid(bytes: &str) -> Oid {
    Oid::hash_object(ObjectType::Blob, bytes.as_bytes()).unwrap()
}

pub(super) fn file(path: &str, source: &str) -> WorkspaceFileRow {
    WorkspaceFileRow {
        rel_path: path.to_owned(),
        blob_oid: oid(source),
        decision: None,
    }
}

pub(super) fn configuration(path: &str, source: &str) -> WorkspaceConfigurationInput {
    WorkspaceConfigurationInput::new(
        path.to_owned(),
        source.as_bytes().to_vec().into_boxed_slice(),
    )
}

const ROOT_POM: &str = "<project><groupId>example</groupId><artifactId>root</artifactId><version>1</version><modules><module>mod</module></modules><dependencies><dependency><groupId>example</groupId><artifactId>other</artifactId><scope>test</scope><optional>true</optional></dependency><dependency><groupId>${unknown}</groupId><artifactId>missing</artifactId><version>${unresolved}</version></dependency></dependencies></project>";
const MODULE_POM: &str =
    "<project><groupId>example</groupId><artifactId>mod</artifactId><version>2</version></project>";

/// A two-project Maven workspace with main and test roots, a direct
/// dependency with an unresolved value, and a source file no root owns.
pub(crate) fn populate_jvm(store: &AnalyzerStore, workspace: &WorkspaceId) -> WorkspaceSnapshotId {
    let generation = store
        .ensure_language_epoch_value("java", "workspace-seed-test")
        .unwrap();
    let snapshot = store
        .sync_workspace_inputs_for_workspace(
            workspace,
            "java",
            generation,
            &[
                file("src/main/java/p/A.java", "package p; class A {}"),
                file("src/test/java/p/ATest.java", "package p; class ATest {}"),
                file("mod/src/main/java/q/B.java", "package q; class B {}"),
                file("loose/C.java", "class C {}"),
            ],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[
                configuration("pom.xml", ROOT_POM),
                configuration("mod/pom.xml", MODULE_POM),
            ],
            &[],
            &[],
        )
        .unwrap();
    store.reconcile_jvm_package_context(&snapshot).unwrap();
    snapshot
}

/// A second JVM revision: one more source file in the main root of the root
/// project, so the selected context at the first revision differs from the head.
pub(crate) fn advance_jvm(store: &AnalyzerStore, workspace: &WorkspaceId) -> WorkspaceSnapshotId {
    let generation = store
        .ensure_language_epoch_value("java", "workspace-seed-test")
        .unwrap();
    let snapshot = store
        .sync_workspace_inputs_for_workspace(
            workspace,
            "java",
            generation,
            &[
                file("src/main/java/p/A.java", "package p; class A {}"),
                file("src/main/java/p/Later.java", "package p; class Later {}"),
                file("src/test/java/p/ATest.java", "package p; class ATest {}"),
                file("mod/src/main/java/q/B.java", "package q; class B {}"),
                file("loose/C.java", "class C {}"),
            ],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[
                configuration("pom.xml", ROOT_POM),
                configuration("mod/pom.xml", MODULE_POM),
            ],
            &[],
            &[],
        )
        .unwrap();
    store.reconcile_jvm_package_context(&snapshot).unwrap();
    snapshot
}

fn rows(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId, sql: String) -> Vec<String> {
    let snapshot = snapshot.clone();
    store.conn.execute(move |conn| {
        let parameters: Vec<rusqlite::types::Value> = vec![
            snapshot.workspace_id.as_str().to_owned().into(),
            snapshot.lang.clone().into(),
            snapshot.generation.0.into(),
            snapshot.revision.into(),
        ];
        let mut statement = conn.prepare(&sql).unwrap();
        let mut found = statement
            .query_map(rusqlite::params_from_iter(parameters), |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        found.sort();
        found
    })
}

/// Everything the selected JVM readers return for the snapshot's context,
/// without context, project, root or gap ids.
pub(crate) fn jvm_selected_rows(
    store: &AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
) -> Vec<String> {
    const CONTEXT: &str = "(SELECT context_id FROM jvm_context_revisions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)";
    let sql = format!(
            "SELECT 'project|'||pom_path||'|'||directory||'|'||group_id||'|'||artifact_id||'|'||version_state||'|'||ifnull(version_value,'')
               FROM jvm_selected_projects WHERE context_id={CONTEXT}
             UNION ALL
             SELECT 'root_file|'||rel_path||'|'||pom_path||'|'||role||'|'||root_path
               FROM jvm_selected_source_root_files WHERE context_id={CONTEXT}
             UNION ALL
             SELECT 'gap|'||g.code||'|'||g.evidence||'|'||ifnull(p.pom_path,'-')||'|'||ifnull(f.rel_path,'-')
               FROM jvm_selected_context_gaps g
               LEFT JOIN jvm_selected_projects p ON p.context_id=g.context_id AND p.project_id=g.project_id
               LEFT JOIN workspace_file_versions f ON f.file_version_id=g.input_file_version_id
              WHERE g.context_id={CONTEXT}
             UNION ALL
             SELECT 'dependency|'||p.pom_path||'|'||d.ordinal||'|'||d.group_id_state||'|'||ifnull(d.group_id_value,'')||'|'||d.artifact_id_state||'|'||ifnull(d.artifact_id_value,'')
                    ||'|'||d.version_state||'|'||ifnull(d.version_value,'')||'|'||d.scope_state||'|'||ifnull(d.scope_value,'')||'|'||d.optional_state||'|'||ifnull(d.optional_value,'')
               FROM jvm_direct_dependencies d JOIN jvm_selected_projects p ON p.context_id=d.context_id AND p.project_id=d.project_id
              WHERE d.context_id={CONTEXT}
             UNION ALL
             SELECT 'context|'||count(*) FROM jvm_context_revisions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4"
    );
    rows(store, snapshot, sql)
}

/// A selected Go revision with a published source-inventory context, then a
/// workspace package, a standard-library package, one import between them, a
/// module and a file membership written into that context with SQL.
pub(crate) fn populate_go(store: &AnalyzerStore, workspace: &WorkspaceId) -> WorkspaceSnapshotId {
    let generation = store
        .ensure_language_epoch_value("go", "workspace-seed-test")
        .unwrap();
    let snapshot = store
        .sync_workspace_inputs_for_workspace(
            workspace,
            "go",
            generation,
            &[
                file("app/main.go", "package main\n"),
                file("lib/lib.go", "package lib\n"),
            ],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[configuration("go.mod", "module example.com/m\n")],
            &[],
            &[],
        )
        .unwrap();
    let outcome = store
        .publish_go_source_context(
            snapshot.clone(),
            &std::env::temp_dir(),
            &CancellationToken::new(),
        )
        .unwrap();
    let super::super::super::go_package_context::GoContextPublicationOutcome::Published(context) =
        outcome
    else {
        panic!("the Go source context is published: {outcome:?}");
    };
    store
        .conn
        .execute_fixture(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO go_context_domain_modules(context_id,module_dir,module_path) VALUES(?1,'.','example.com/m')",
                [context.context_id],
            )?;
            for (path, name, dir, kind, provenance) in [
                ("example.com/m/app", "main", "/checkout/app", "workspace", "go_tool"),
                ("example.com/m/lib", "lib", "/checkout/lib", "workspace", "go_tool"),
                ("fmt", "fmt", "/goroot/src/fmt", "standard", "go_tool"),
            ] {
                let mut unit_key = [0_u8; 32];
                unit_key[0] = path.len() as u8;
                tx.execute(
                    "INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,provider_kind,provider_provenance,unit_key)
                     VALUES(?1,?2,?3,'',?4,?5,1,jsonb('[]'),?6,?7,?8)",
                    params![context.context_id, path, name, dir, [path.len() as u8; 32], kind, provenance, unit_key],
                )?;
            }
            tx.execute(
                "INSERT INTO go_package_files(package_id,source_role,rel_path)
                 SELECT package_id,'go',CASE tool_import_path WHEN 'example.com/m/app' THEN 'app/main.go' ELSE 'lib/lib.go' END
                 FROM go_package_instances WHERE context_id=?1 AND provider_kind='workspace'",
                [context.context_id],
            )?;
            tx.execute(
                "INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,target_package_id,complete,gaps)
                 SELECT ?1,importer.package_id,target.tool_import_path,'go',target.package_id,1,jsonb('[]')
                 FROM go_package_instances importer JOIN go_package_instances target
                   ON target.context_id=importer.context_id AND target.tool_import_path IN ('example.com/m/lib','fmt')
                 WHERE importer.context_id=?1 AND importer.tool_import_path='example.com/m/app'",
                [context.context_id],
            )?;
            tx.commit()
        })
        .unwrap();
    snapshot
}

/// The Go context selected at the snapshot's revision, without ids.
pub(crate) fn go_selected_rows(
    store: &AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
) -> Vec<String> {
    let selected_contexts = "SELECT c.context_id FROM go_context_selections s JOIN go_context_publications c ON c.selection_id=s.selection_id
        WHERE s.workspace_id=?1 AND s.lang=?2 AND s.generation=?3 AND c.valid_from<=?4 AND (c.valid_until IS NULL OR ?4<c.valid_until)";
    let sql = format!(
            "SELECT 'selection|'||hex(s.base_profile_digest)||'|'||s.domain_dir||'|'||s.gowork_path||'|'||hex(s.profile_digest)||'|'||hex(s.derivation_identity)
                    ||'|'||hex(c.input_digest)||'|'||hex(c.publication_digest)||'|'||c.complete||'|'||json(c.gaps)
               FROM go_context_selections s JOIN go_context_publications c ON c.selection_id=s.selection_id
              WHERE c.context_id IN ({selected_contexts})
             UNION ALL
             SELECT 'module|'||module_dir||'|'||module_path FROM go_context_domain_modules WHERE context_id IN ({selected_contexts})
             UNION ALL
             SELECT 'package|'||p.tool_import_path||'|'||p.package_name||'|'||p.for_test||'|'||p.provider_directory||'|'||hex(p.provider_digest)||'|'||p.complete||'|'||json(p.gaps)
                    ||'|'||p.provider_kind||'|'||ifnull(p.provider_module_path,'')||'|'||ifnull(p.provider_module_version,'')||'|'||p.provider_provenance||'|'||hex(p.unit_key)
               FROM go_package_instances p WHERE p.context_id IN ({selected_contexts})
             UNION ALL
             SELECT 'file|'||p.tool_import_path||'|'||f.source_role||'|'||f.rel_path
               FROM go_package_files f JOIN go_package_instances p ON p.package_id=f.package_id WHERE p.context_id IN ({selected_contexts})
             UNION ALL
             SELECT 'import|'||importer.tool_import_path||'|'||i.import_role||'|'||i.source_spelling||'|'||ifnull(target.tool_import_path,'-')||'|'||i.complete||'|'||json(i.gaps)
               FROM go_package_imports i JOIN go_package_instances importer ON importer.package_id=i.importer_package_id
               LEFT JOIN go_package_instances target ON target.package_id=i.target_package_id
              WHERE i.context_id IN ({selected_contexts})"
    );
    rows(store, snapshot, sql)
}

const SDK_PROJECT: &str = "<Project Sdk=\"Microsoft.NET.Sdk\" />";

fn decision(seed: u8) -> Option<FileVersionDecision> {
    Some(FileVersionDecision {
        decision_digest: [seed; 32],
        assignment_digest: [seed.wrapping_add(1); 32],
    })
}

/// Two C# revisions of one workspace: the second edits `App/Util.cs`, so the
/// first revision's membership and coverage rows are closed intervals. The
/// compilation set is selected at the second revision only. Returns the second
/// revision's snapshot.
pub(crate) fn populate_csharp(
    store: &AnalyzerStore,
    workspace: &WorkspaceId,
) -> WorkspaceSnapshotId {
    let generation = store
        .ensure_language_epoch_value("csharp", "workspace-seed-test")
        .unwrap();
    let sync = |util: &str| {
        let mut program = file("App/Program.cs", "class Program {}");
        program.decision = decision(1);
        let mut util = file("App/Util.cs", util);
        util.decision = decision(3);
        let mut lib = file("Lib/Lib.cs", "class Lib {}");
        lib.decision = decision(5);
        store
            .sync_workspace_inputs_for_workspace(
                workspace,
                "csharp",
                generation,
                &[program, util, lib],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[
                    configuration("App/App.csproj", SDK_PROJECT),
                    configuration("Lib/Lib.csproj", SDK_PROJECT),
                ],
                &[],
                &[],
            )
            .unwrap()
    };
    let first = sync("class Util {}");
    let second = sync("class Util { void M() {} }");
    assert_eq!(second.revision, first.revision + 1);
    let snapshot = second.clone();
    store
        .conn
        .execute_fixture(move |conn| {
            let tx = conn.transaction()?;
            let identity = crate::analyzer::store::csharp_compilation::derivation_identity();
            let (ws, generation, revision) = (
                snapshot.workspace_id.as_str().to_owned(),
                snapshot.generation.0,
                snapshot.revision,
            );
            tx.execute(
                "INSERT INTO csharp_compilation_sets(workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps)
                 VALUES(?1,'csharp',?2,?3,?4,?5,jsonb('[[\"code\",\"App/App.csproj\",\"evidence\"]]'))",
                params![ws, generation, identity, [7_u8; 32], [8_u8; 32]],
            )?;
            let set = tx.last_insert_rowid();
            let mut compilation = Vec::new();
            for (path, usings) in [("App/App.csproj", "[[\"using\",[\"System\"],null,\"sdk\"]]"), ("Lib/Lib.csproj", "[]")] {
                tx.execute(
                    "INSERT INTO csharp_compilations(set_id,project_path,references_complete,transitive_flow,assembly_name,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to)
                     VALUES(?1,?2,1,1,?3,1,1,jsonb(?4),jsonb('[\"Friend\"]'))",
                    params![set, path, path.trim_end_matches(".csproj"), usings],
                )?;
                compilation.push(tx.last_insert_rowid());
            }
            for (&id, glob) in compilation.iter().zip(["App", "Lib"]) {
                tx.execute(
                    "INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path,excluded_trees,gap_indices)
                     VALUES(?1,0,?2,'default_tree',?3,jsonb('[\"obj\"]'),jsonb('[]'))",
                    params![id, set, glob],
                )?;
                tx.execute(
                    "INSERT INTO csharp_compilation_symbols(compilation_id,symbol,source) VALUES(?1,'NET','sdk'),(?1,'DEBUG','define_constants')",
                    [id],
                )?;
            }
            tx.execute(
                "INSERT INTO csharp_project_references(from_compilation_id,target_compilation_id) VALUES(?1,?2)",
                [compilation[0], compilation[1]],
            )?;
            tx.execute(
                "INSERT INTO csharp_compilation_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,'csharp',?2,?3,?4)",
                params![ws, generation, revision, set],
            )?;
            // Membership: `App/Util.cs` has a closed first-revision interval
            // on its first version and an open second-revision interval on its
            // current one; the other files are open from the first revision.
            let members: [(&str, i64, usize); 3] =
                [("App/Program.cs", 1, 0), ("App/Util.cs", 2, 0), ("Lib/Lib.cs", 1, 1)];
            for (path, from, compilation_index) in members {
                tx.execute(
                    "INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from,valid_until)
                     SELECT ?1,'csharp',?2,?3,?4,file_version_id,?5,NULL FROM workspace_file_versions
                      WHERE workspace_id=?1 AND lang='csharp' AND generation=?2 AND rel_path=?4 AND valid_until IS NULL",
                    params![ws, generation, compilation[compilation_index], path, from],
                )?;
            }
            tx.execute(
                "INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from,valid_until)
                 SELECT ?1,'csharp',?2,?3,'App/Util.cs',file_version_id,1,2 FROM workspace_file_versions
                  WHERE workspace_id=?1 AND lang='csharp' AND generation=?2 AND rel_path='App/Util.cs' AND valid_until=2",
                params![ws, generation, compilation[0]],
            )?;
            for (id, expected) in compilation.iter().zip([2_i64, 1]) {
                for (from, until, complete) in [(1_i64, Some(2_i64), 0_i64), (2, None, 1)] {
                    tx.execute(
                        "INSERT INTO csharp_compilation_using_coverage(workspace_id,lang,generation,compilation_id,valid_from,valid_until,membership_complete,publications_expected,publications_installed,metadata_complete,reasons)
                         VALUES(?1,'csharp',?2,?3,?4,?5,?6,?7,?7,1,jsonb('[]'))",
                        params![ws, generation, id, from, until, complete, expected],
                    )?;
                }
            }
            // The selection and decision inserts withdrew the revision's
            // completeness certificate; the fixture's revision is complete.
            tx.execute(
                "INSERT OR IGNORE INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,'csharp',?2,?3)",
                params![ws, generation, revision],
            )?;
            tx.commit()
        })
        .unwrap();
    second
}

/// The C# rows selected at the snapshot's revision, without ids.
pub(crate) fn csharp_selected_rows(
    store: &AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
) -> Vec<String> {
    const SET: &str = "(SELECT set_id FROM csharp_compilation_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)";
    let live = |alias: &str| {
        format!(
            "{alias}.valid_from<=?4 AND ({alias}.valid_until IS NULL OR ?4<{alias}.valid_until)"
        )
    };
    let (member, coverage, version) = (live("m"), live("u"), live("v"));
    let sql = format!(
            "SELECT 'set|'||hex(derivation_identity)||'|'||hex(input_digest)||'|'||hex(output_digest)||'|'||reclaiming||'|'||json(gaps)
               FROM csharp_compilation_sets WHERE set_id={SET}
             UNION ALL
             SELECT 'compilation|'||ifnull(project_path,'-')||'|'||references_complete||'|'||transitive_flow||'|'||ifnull(assembly_name,'-')||'|'||global_usings_complete||'|'||internals_visible_to_complete
                    ||'|'||json(global_usings)||'|'||json(internals_visible_to)||'|'||configuration||'|'||ifnull(target_framework,'-')||'|'||symbols_closed||'|'||ifnull(open_reason,'-')
                    ||'|'||inventory_open||'|'||json(inventory_gap_indices)||'|'||json(named_open_symbols)
               FROM csharp_compilations WHERE set_id={SET}
             UNION ALL
             SELECT 'item|'||ifnull(c.project_path,'-')||'|'||i.ordinal||'|'||i.kind||'|'||i.rel_path||'|'||ifnull(json(i.excluded_trees),'-')||'|'||json(i.gap_indices)
               FROM csharp_compilation_items i JOIN csharp_compilations c ON c.compilation_id=i.compilation_id WHERE c.set_id={SET} AND i.set_id=c.set_id
             UNION ALL
             SELECT 'symbol|'||ifnull(c.project_path,'-')||'|'||s.symbol||'|'||s.source
               FROM csharp_compilation_symbols s JOIN csharp_compilations c ON c.compilation_id=s.compilation_id WHERE c.set_id={SET}
             UNION ALL
             SELECT 'reference|'||ifnull(f.project_path,'-')||'|'||ifnull(t.project_path,'-')
               FROM csharp_project_references r JOIN csharp_compilations f ON f.compilation_id=r.from_compilation_id
               JOIN csharp_compilations t ON t.compilation_id=r.target_compilation_id WHERE f.set_id={SET} AND t.set_id={SET}
             UNION ALL
             SELECT 'member|'||ifnull(c.project_path,'-')||'|'||m.rel_path||'|'||v.blob_oid||'|'||ifnull(hex(v.decision_digest),'-')
               FROM csharp_compilation_members m JOIN csharp_compilations c ON c.compilation_id=m.compilation_id
               JOIN workspace_file_versions v ON v.file_version_id=m.file_version_id
              WHERE c.set_id={SET} AND m.workspace_id=?1 AND {member}
             UNION ALL
             SELECT 'coverage|'||ifnull(c.project_path,'-')||'|'||u.membership_complete||'|'||u.publications_expected||'|'||u.publications_installed||'|'||u.metadata_complete||'|'||json(u.reasons)
               FROM csharp_compilation_using_coverage u JOIN csharp_compilations c ON c.compilation_id=u.compilation_id
              WHERE c.set_id={SET} AND u.workspace_id=?1 AND {coverage}
             UNION ALL
             SELECT 'decision|'||v.rel_path||'|'||hex(v.decision_digest)||'|'||hex(v.assignment_digest)
               FROM workspace_file_versions v
              WHERE v.decision_digest IS NOT NULL AND v.workspace_id=?1 AND v.lang=?2 AND v.generation=?3 AND {version}"
    );
    rows(store, snapshot, sql)
}

/// Give the snapshot a selected dependency evidence set (two evidence rows with
/// locations, one gap) with SQL unless its language's publisher already
/// selected one.
pub(crate) fn populate_dependency_evidence(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) {
    let snapshot = snapshot.clone();
    store
        .conn
        .execute_fixture(move |conn| {
            let tx = conn.transaction()?;
            // The language's own publisher may already have selected a set.
            let selected: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)",
                params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision],
                |row| row.get(0),
            )?;
            if selected {
                return Ok(());
            }
            tx.execute(
                "INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind)
                 VALUES(?1,?2,?3,'seed-test-digest','selection_owned')",
                params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0],
            )?;
            let set = tx.last_insert_rowid();
            for (id, package) in [("a", "left-pad"), ("b", "right-pad")] {
                tx.execute(
                    "INSERT INTO dependency_file_evidence(set_id,id,ecosystem,package,kind,scope,conditions,build_file,source_digest,start_byte,end_byte,complete,start_line,start_column,end_line,end_column,slice_sha256)
                     VALUES(?1,?2,'npm',?3,'declared','runtime','[]','package.json','digest',0,10,1,1,0,1,10,zeroblob(32))",
                    params![set, id, package],
                )?;
            }
            tx.execute(
                "INSERT INTO dependency_file_gaps(set_id,ordinal,kind,build_file,start_byte,end_byte,message) VALUES(?1,0,'limit','package.json',0,0,'capped')",
                [set],
            )?;
            tx.execute(
                "INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,?2,?3,?4,?5)",
                params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision, set],
            )?;
            tx.commit()
        })
        .unwrap();
}

/// The dependency evidence selected at the snapshot's revision, without ids.
pub(crate) fn dependency_evidence_rows(
    store: &AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
) -> Vec<String> {
    const SET: &str = "(SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)";
    let sql = format!(
            "SELECT 'set|'||input_digest||'|'||ownership_kind||'|'||reclaiming FROM dependency_evidence_sets WHERE set_id={SET}
             UNION ALL
             SELECT 'evidence|'||e.id||'|'||e.package||'|'||e.kind||'|'||e.scope||'|'||e.conditions||'|'||e.build_file||'|'||e.complete
                    ||'|'||e.start_line||'|'||e.end_line||'|'||hex(e.slice_sha256)
               FROM dependency_file_evidence e WHERE e.set_id={SET}
             UNION ALL
             SELECT 'gap|'||ordinal||'|'||kind||'|'||build_file||'|'||message FROM dependency_file_gaps WHERE set_id={SET}"
    );
    rows(store, snapshot, sql)
}
