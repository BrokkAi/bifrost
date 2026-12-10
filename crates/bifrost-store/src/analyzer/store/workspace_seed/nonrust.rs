//! The non-Rust half of workspace seeding: C# compilation sets, JVM package
//! contexts, Go package contexts and dependency evidence, copied from the
//! source revision `(T, R)` of each language to `(B, 1)`.
//!
//! The caller already inserted the destination revisions and every selected
//! `workspace_file_versions` row, and recorded the file-version remapping in
//! `TEMP workspace_seed_file_versions`. This module copies, per source
//! language, only the rows selected at `R`, collapses their intervals to
//! `[1, NULL)`, gives surrogate rows fresh ids and keeps the shared
//! content-addressed ids (blobs, root imports). A family's selection or
//! publication row is inserted after the rows it selects. A row that cannot be
//! remapped is an error: the transaction rolls back and the caller falls back
//! to an ordinary build, never to a partial copy.
//!
//! It creates no TEMP table. Id maps are in memory, or are natural-key joins
//! (`go_package_instances` is unique on `(context_id, tool_import_path)`).
//!
//! The completeness marker is not written here. Inserting a C# selection or
//! decision deletes the destination marker through triggers, so the caller
//! writes the marker after this function.

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
use brokk_bifrost_core::cache_gc::RUST_ACQUIRED_CARGO_CONFIG_FAMILY;
use brokk_bifrost_core::hash::HashMap;
use rusqlite::{ToSql, Transaction};

use super::super::{Result, StoreError, WorkspaceId, WorkspaceSnapshotId, WorkspaceSnapshots};

/// The destination revision of every seeded slice.
const DESTINATION_REVISION: i64 = 1;

/// Joins a source row to its destination file version.
const FILE_MAP: &str = "JOIN workspace_seed_file_versions AS files ON files.source_file_version_id = src.file_version_id";
const MAPPED_FILE: &str = "files.destination_file_version_id";

type Binds<'a> = &'a [(&'a str, &'a dyn ToSql)];

/// Copy the non-Rust rows selected by `source` into `destination` at
/// revision 1.
pub(super) fn copy_nonrust(
    tx: &Transaction<'_>,
    source: &WorkspaceSnapshots,
    destination: &WorkspaceId,
) -> Result<()> {
    let mut slices: Vec<&WorkspaceSnapshotId> = source.values().collect();
    slices.sort_unstable_by(|left, right| left.lang.cmp(&right.lang));
    for slice in slices {
        let copier = SliceCopier {
            tx,
            slice,
            destination: destination.as_str(),
        };
        match slice.lang.as_str() {
            "csharp" => copier.csharp()?,
            "go" => copier.go()?,
            "java" | "kotlin" | "scala" => copier.jvm()?,
            _ => {}
        }
        copier.dependency_evidence()?;
    }
    Ok(())
}

/// One `INSERT INTO table SELECT ... FROM table AS src ...` that copies every
/// column of `table` verbatim except the rewritten and omitted ones. The
/// column list comes from the live schema, so a column added later is copied
/// instead of silently defaulted.
struct CopySpec<'a> {
    table: &'a str,
    /// Columns SQLite allocates (rowid aliases): not copied.
    omit: &'a [&'a str],
    /// Columns copied as the given SQL expression instead of `src.<column>`.
    rewrite: &'a [(&'a str, &'a str)],
    /// Joins needed to evaluate `filter`; they also select the counted rows.
    source_joins: &'a str,
    /// Joins to destination rows; a source row without a partner is an error.
    target_joins: &'a str,
    /// Which source rows to copy.
    filter: &'a str,
    /// Extra condition on the inserted rows only; rows it drops are an error.
    insert_filter: &'a str,
}

struct PreparedCopy {
    insert: String,
    count: String,
    table: String,
    filter: String,
}

impl CopySpec<'_> {
    fn prepare(&self, tx: &Transaction<'_>) -> Result<PreparedCopy> {
        let columns = tx
            .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?
            .query_map([self.table], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(!columns.is_empty(), "unknown table {}", self.table);
        for named in self
            .omit
            .iter()
            .chain(self.rewrite.iter().map(|(name, _)| name))
        {
            assert!(
                columns.iter().any(|column| column == named),
                "{} has no column {named}",
                self.table
            );
        }
        let mut names = Vec::new();
        let mut values = Vec::new();
        for column in &columns {
            if self.omit.contains(&column.as_str()) {
                continue;
            }
            names.push(column.as_str());
            match self.rewrite.iter().find(|(name, _)| name == column) {
                Some((_, expression)) => values.push((*expression).to_owned()),
                None => values.push(format!("src.{column}")),
            }
        }
        let insert_filter = if self.insert_filter.is_empty() {
            String::new()
        } else {
            format!(" AND ({})", self.insert_filter)
        };
        Ok(PreparedCopy {
            insert: format!(
                "INSERT INTO {table}({names}) SELECT {values} FROM {table} AS src {source_joins} {target_joins} WHERE {filter}{insert_filter}",
                table = self.table,
                names = names.join(","),
                values = values.join(","),
                source_joins = self.source_joins,
                target_joins = self.target_joins,
                filter = self.filter,
            ),
            count: format!(
                "SELECT count(*) FROM {table} AS src {source_joins} WHERE {filter}",
                table = self.table,
                source_joins = self.source_joins,
                filter = self.filter,
            ),
            table: self.table.to_owned(),
            filter: self.filter.to_owned(),
        })
    }
}

impl PreparedCopy {
    /// Insert the selected rows and require that every selected source row was
    /// copied. Returns the number of rows copied.
    fn run(&self, tx: &Transaction<'_>, binds: Binds<'_>) -> Result<usize> {
        let expected = query_ids(tx, &self.count, binds)?[0] as usize;
        let copied = execute(tx, &self.insert, binds)?;
        if copied != expected {
            return Err(StoreError::new(format!(
                "workspace seed copied {copied} of {expected} {} rows where {}",
                self.table, self.filter
            )));
        }
        Ok(copied)
    }
}

fn bind(statement: &mut rusqlite::Statement<'_>, binds: Binds<'_>) -> Result<()> {
    for (name, value) in binds {
        if let Some(index) = statement.parameter_index(name)? {
            statement.raw_bind_parameter(index, value)?;
        }
    }
    Ok(())
}

/// Run `sql`, binding each named parameter the statement uses.
fn execute(tx: &Transaction<'_>, sql: &str, binds: Binds<'_>) -> Result<usize> {
    let mut statement = tx.prepare_cached(sql)?;
    bind(&mut statement, binds)?;
    Ok(statement.raw_execute()?)
}

fn query<T>(
    tx: &Transaction<'_>,
    sql: &str,
    binds: Binds<'_>,
    read: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut statement = tx.prepare_cached(sql)?;
    bind(&mut statement, binds)?;
    let mut rows = statement.raw_query();
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(read(row)?);
    }
    Ok(result)
}

/// The first column of every row, as integers.
fn query_ids(tx: &Transaction<'_>, sql: &str, binds: Binds<'_>) -> Result<Vec<i64>> {
    query(tx, sql, binds, |row| row.get(0))
}

fn mapped(map: &HashMap<i64, i64>, source: i64, what: &str) -> Result<i64> {
    map.get(&source)
        .copied()
        .ok_or_else(|| StoreError::new(format!("workspace seed has no copied {what} {source}")))
}

struct SliceCopier<'a> {
    tx: &'a Transaction<'a>,
    slice: &'a WorkspaceSnapshotId,
    destination: &'a str,
}

impl SliceCopier<'_> {
    /// Run `f` with the bindings every statement of this slice shares.
    fn with<T>(&self, extra: Binds<'_>, f: impl FnOnce(Binds<'_>) -> Result<T>) -> Result<T> {
        let mut binds: Vec<(&str, &dyn ToSql)> = vec![
            (":src_ws", &self.slice.workspace_id.0),
            (":src_lang", &self.slice.lang),
            (":src_gen", &self.slice.generation.0),
            (":src_rev", &self.slice.revision),
            (":dst_ws", &self.destination),
            (":dst_rev", &DESTINATION_REVISION),
        ];
        binds.extend_from_slice(extra);
        f(&binds)
    }

    fn insert_one(&self, spec: &CopySpec<'_>, extra: Binds<'_>) -> Result<i64> {
        let prepared = spec.prepare(self.tx)?;
        self.with(extra, |binds| {
            prepared.run(self.tx, binds)?;
            Ok(self.tx.last_insert_rowid())
        })
    }

    // ---- C# -------------------------------------------------------------

    /// The compilation set selected at `R`, its compilations, the project
    /// graph, membership, using coverage and global usings. The selection row
    /// is last. Only a set of the current derivation is copied: another one
    /// proves nothing and is republished on demand.
    fn csharp(&self) -> Result<()> {
        let tx = self.tx;
        let identity = super::super::csharp_compilation::derivation_identity();
        let sets = self.with(&[(":identity", &identity)], |binds| {
            query_ids(
                tx,
                "SELECT sets.set_id FROM csharp_compilation_selections AS selection
                 JOIN csharp_compilation_sets AS sets ON sets.set_id = selection.set_id
                 WHERE selection.workspace_id = :src_ws AND selection.lang = :src_lang
                   AND selection.generation = :src_gen AND selection.revision = :src_rev
                   AND sets.derivation_identity = :identity AND sets.reclaiming = 0",
                binds,
            )
        })?;
        let Some(&source_set) = sets.first() else {
            return Ok(());
        };
        let dest_set = self.insert_one(
            &CopySpec {
                table: "csharp_compilation_sets",
                omit: &["set_id"],
                rewrite: &[("workspace_id", ":dst_ws")],
                source_joins: "",
                target_joins: "",
                filter: "src.set_id = :src_set",
                insert_filter: "",
            },
            &[(":src_set", &source_set)],
        )?;

        let compilation = CopySpec {
            table: "csharp_compilations",
            omit: &["compilation_id"],
            rewrite: &[("set_id", ":dst_set")],
            source_joins: "",
            target_joins: "",
            filter: "src.compilation_id = :src_compilation",
            insert_filter: "",
        }
        .prepare(tx)?;
        let by_compilation = |table, rewrite: &'static [(&'static str, &'static str)]| {
            CopySpec {
                table,
                omit: &[],
                rewrite,
                source_joins: "",
                target_joins: "",
                filter: "src.compilation_id = :src_compilation",
                insert_filter: "",
            }
            .prepare(tx)
        };
        let items = by_compilation(
            "csharp_compilation_items",
            &[
                ("compilation_id", ":dst_compilation"),
                ("set_id", ":dst_set"),
            ],
        )?;
        let symbols = by_compilation(
            "csharp_compilation_symbols",
            &[("compilation_id", ":dst_compilation")],
        )?;
        let interval = |table| {
            CopySpec {
                table,
                omit: &[],
                rewrite: &[
                    ("workspace_id", ":dst_ws"),
                    ("compilation_id", ":dst_compilation"),
                    ("valid_from", ":dst_rev"),
                    ("valid_until", "NULL"),
                ],
                source_joins: "",
                target_joins: "",
                filter: "src.workspace_id = :src_ws AND src.compilation_id = :src_compilation AND src.valid_from <= :src_rev
                    AND (src.valid_until IS NULL OR :src_rev < src.valid_until)",
                insert_filter: "",
            }
            .prepare(tx)
        };
        let coverage = interval("csharp_compilation_using_coverage")?;
        let extent = interval("csharp_global_using_extent")?;
        let members = CopySpec {
            table: "csharp_compilation_members",
            omit: &[],
            rewrite: &[
                ("workspace_id", ":dst_ws"),
                ("compilation_id", ":dst_compilation"),
                ("file_version_id", MAPPED_FILE),
                ("valid_from", ":dst_rev"),
                ("valid_until", "NULL"),
            ],
            source_joins: "",
            target_joins: FILE_MAP,
            filter: "src.workspace_id = :src_ws AND src.compilation_id = :src_compilation AND src.valid_from <= :src_rev
                AND (src.valid_until IS NULL OR :src_rev < src.valid_until)",
            insert_filter: "",
        }
        .prepare(tx)?;
        let edge = CopySpec {
            table: "csharp_project_references",
            omit: &[],
            rewrite: &[
                ("from_compilation_id", ":dst_compilation"),
                ("target_compilation_id", ":dst_target"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.from_compilation_id = :src_compilation AND src.target_compilation_id = :src_target",
            insert_filter: "",
        }
        .prepare(tx)?;

        let source_compilations = query_ids(
            tx,
            "SELECT compilation_id FROM csharp_compilations WHERE set_id = :src_set ORDER BY compilation_id",
            &[(":src_set", &source_set)],
        )?;
        let mut compilations = HashMap::default();
        for &source in &source_compilations {
            let dest = self.with(
                &[(":src_compilation", &source), (":dst_set", &dest_set)],
                |binds| {
                    compilation.run(tx, binds)?;
                    Ok(tx.last_insert_rowid())
                },
            )?;
            compilations.insert(source, dest);
        }
        for &source in &source_compilations {
            let dest = mapped(&compilations, source, "C# compilation")?;
            self.with(
                &[
                    (":src_compilation", &source),
                    (":dst_compilation", &dest),
                    (":dst_set", &dest_set),
                ],
                |binds| {
                    for prepared in [&items, &symbols, &members, &coverage, &extent] {
                        prepared.run(tx, binds)?;
                    }
                    Ok(())
                },
            )?;
            for target in query_ids(
                tx,
                "SELECT target_compilation_id FROM csharp_project_references WHERE from_compilation_id = :src_compilation ORDER BY 1",
                &[(":src_compilation", &source)],
            )? {
                let dest_target = mapped(&compilations, target, "C# referenced compilation")?;
                self.with(
                    &[
                        (":src_compilation", &source),
                        (":dst_compilation", &dest),
                        (":src_target", &target),
                        (":dst_target", &dest_target),
                    ],
                    |binds| edge.run(tx, binds).map(drop),
                )?;
            }
        }

        let selection = CopySpec {
            table: "csharp_compilation_selections",
            omit: &[],
            rewrite: &[
                ("workspace_id", ":dst_ws"),
                ("revision", ":dst_rev"),
                ("set_id", ":dst_set"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.workspace_id = :src_ws AND src.lang = :src_lang AND src.generation = :src_gen AND src.revision = :src_rev",
            insert_filter: "",
        }
        .prepare(tx)?;
        self.with(&[(":dst_set", &dest_set)], |binds| {
            selection.run(tx, binds).map(drop)
        })
    }

    // ---- JVM ------------------------------------------------------------

    /// The package context of the current derivation selected at `R`: its
    /// projects, source roots and their files, direct dependencies and gaps.
    fn jvm(&self) -> Result<()> {
        let tx = self.tx;
        let identity = super::super::jvm_package_context::jvm_context_derivation_identity();
        let contexts = self.with(&[(":identity", &identity)], |binds| {
            query_ids(
                tx,
                "SELECT context_id FROM jvm_context_revisions
                 WHERE workspace_id = :src_ws AND lang = :src_lang AND generation = :src_gen
                   AND revision = :src_rev AND derivation_identity = :identity",
                binds,
            )
        })?;
        let Some(&source_context) = contexts.first() else {
            return Ok(());
        };
        let dest_context = self.insert_one(
            &CopySpec {
                table: "jvm_context_revisions",
                omit: &["context_id"],
                rewrite: &[("workspace_id", ":dst_ws"), ("revision", ":dst_rev")],
                source_joins: "",
                target_joins: "",
                filter: "src.context_id = :src_context",
                insert_filter: "",
            },
            &[(":src_context", &source_context)],
        )?;

        let project = CopySpec {
            table: "jvm_projects",
            omit: &["project_id"],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("pom_file_version_id", "files.destination_file_version_id"),
            ],
            source_joins: "",
            target_joins: "JOIN workspace_seed_file_versions AS files ON files.source_file_version_id = src.pom_file_version_id",
            filter: "src.project_id = :src_project",
            insert_filter: "",
        }
        .prepare(tx)?;
        let root = CopySpec {
            table: "jvm_source_roots",
            omit: &["root_id"],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("project_id", ":dst_project"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.root_id = :src_root",
            insert_filter: "",
        }
        .prepare(tx)?;
        let root_files = CopySpec {
            table: "jvm_source_root_files",
            omit: &[],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("root_id", ":dst_root"),
                ("source_file_version_id", "files.destination_file_version_id"),
            ],
            source_joins: "",
            target_joins: "JOIN workspace_seed_file_versions AS files ON files.source_file_version_id = src.source_file_version_id",
            filter: "src.root_id = :src_root",
            insert_filter: "",
        }
        .prepare(tx)?;
        let dependencies = CopySpec {
            table: "jvm_direct_dependencies",
            omit: &[],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("project_id", ":dst_project"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.project_id = :src_project",
            insert_filter: "",
        }
        .prepare(tx)?;
        // A gap names its project (or none) and optionally one input file.
        let gaps = CopySpec {
            table: "jvm_context_gaps",
            omit: &["gap_id"],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("project_id", ":dst_project"),
                ("input_file_version_id", "files.destination_file_version_id"),
            ],
            source_joins: "",
            target_joins: "LEFT JOIN workspace_seed_file_versions AS files ON files.source_file_version_id = src.input_file_version_id",
            filter: "src.context_id = :src_context AND src.project_id IS :src_project",
            insert_filter: "src.input_file_version_id IS NULL OR files.source_file_version_id IS NOT NULL",
        }
        .prepare(tx)?;

        let source_projects = query_ids(
            tx,
            "SELECT project_id FROM jvm_projects WHERE context_id = :src_context ORDER BY project_id",
            &[(":src_context", &source_context)],
        )?;
        let mut projects = HashMap::default();
        for &source in &source_projects {
            let dest = self.with(
                &[(":src_project", &source), (":dst_context", &dest_context)],
                |binds| {
                    project.run(tx, binds)?;
                    Ok(tx.last_insert_rowid())
                },
            )?;
            projects.insert(source, dest);
        }
        for &source in &source_projects {
            let dest_project = mapped(&projects, source, "JVM project")?;
            for source_root in query_ids(
                tx,
                "SELECT root_id FROM jvm_source_roots WHERE project_id = :src_project ORDER BY root_id",
                &[(":src_project", &source)],
            )? {
                let dest_root = self.with(
                    &[
                        (":src_root", &source_root),
                        (":dst_project", &dest_project),
                        (":dst_context", &dest_context),
                    ],
                    |binds| {
                        root.run(tx, binds)?;
                        Ok(tx.last_insert_rowid())
                    },
                )?;
                self.with(
                    &[
                        (":src_root", &source_root),
                        (":dst_root", &dest_root),
                        (":dst_context", &dest_context),
                    ],
                    |binds| root_files.run(tx, binds).map(drop),
                )?;
            }
            self.with(
                &[
                    (":src_project", &source),
                    (":dst_project", &dest_project),
                    (":dst_context", &dest_context),
                ],
                |binds| dependencies.run(tx, binds).map(drop),
            )?;
        }
        // Gaps of each project, and the context-level gaps (no project).
        let no_project: Option<i64> = None;
        let none_destination: Option<i64> = None;
        self.with(
            &[
                (":src_context", &source_context),
                (":dst_context", &dest_context),
                (":src_project", &no_project),
                (":dst_project", &none_destination),
            ],
            |binds| gaps.run(tx, binds).map(drop),
        )?;
        for &source in &source_projects {
            let dest_project = mapped(&projects, source, "JVM project")?;
            self.with(
                &[
                    (":src_context", &source_context),
                    (":dst_context", &dest_context),
                    (":src_project", &source),
                    (":dst_project", &dest_project),
                ],
                |binds| gaps.run(tx, binds).map(drop),
            )?;
        }
        Ok(())
    }

    // ---- Go -------------------------------------------------------------

    /// The Go selections with a publication live at `R`, and that
    /// publication's modules, packages, package files and imports. Workspace
    /// package directories and digests are copied verbatim: they name the
    /// source checkout, which the readers treat as an opaque equality key.
    fn go(&self) -> Result<()> {
        let tx = self.tx;
        let identity = super::super::go_package_context::derivation_identity();
        let selection = CopySpec {
            table: "go_context_selections",
            omit: &["selection_id"],
            rewrite: &[("workspace_id", ":dst_ws")],
            source_joins: "",
            target_joins: "",
            filter: "src.selection_id = :src_selection",
            insert_filter: "",
        }
        .prepare(tx)?;
        let publication = CopySpec {
            table: "go_context_publications",
            omit: &["context_id"],
            rewrite: &[
                ("selection_id", ":dst_selection"),
                ("workspace_id", ":dst_ws"),
                ("valid_from", ":dst_rev"),
                ("valid_until", "NULL"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.context_id = :src_context",
            insert_filter: "",
        }
        .prepare(tx)?;
        let modules = CopySpec {
            table: "go_context_domain_modules",
            omit: &[],
            rewrite: &[("context_id", ":dst_context")],
            source_joins: "",
            target_joins: "",
            filter: "src.context_id = :src_context",
            insert_filter: "",
        }
        .prepare(tx)?;
        let packages = CopySpec {
            table: "go_package_instances",
            omit: &["package_id"],
            rewrite: &[("context_id", ":dst_context")],
            source_joins: "",
            target_joins: "",
            filter: "src.context_id = :src_context",
            insert_filter: "",
        }
        .prepare(tx)?;
        // A package is `(context_id, tool_import_path)`; join the destination
        // package to the source package by that key.
        let files = CopySpec {
            table: "go_package_files",
            omit: &[],
            rewrite: &[("package_id", "dst_package.package_id")],
            source_joins: "JOIN go_package_instances AS src_package ON src_package.package_id = src.package_id",
            target_joins: "JOIN go_package_instances AS dst_package ON dst_package.context_id = :dst_context
                AND dst_package.tool_import_path = src_package.tool_import_path",
            filter: "src_package.context_id = :src_context",
            insert_filter: "",
        }
        .prepare(tx)?;
        let imports = CopySpec {
            table: "go_package_imports",
            omit: &["import_id"],
            rewrite: &[
                ("context_id", ":dst_context"),
                ("importer_package_id", "dst_importer.package_id"),
                ("target_package_id", "dst_target.package_id"),
            ],
            source_joins: "JOIN go_package_instances AS src_importer ON src_importer.package_id = src.importer_package_id
                LEFT JOIN go_package_instances AS src_target ON src_target.package_id = src.target_package_id",
            target_joins: "JOIN go_package_instances AS dst_importer ON dst_importer.context_id = :dst_context
                AND dst_importer.tool_import_path = src_importer.tool_import_path
                LEFT JOIN go_package_instances AS dst_target ON dst_target.context_id = :dst_context
                AND dst_target.tool_import_path = src_target.tool_import_path",
            filter: "src.context_id = :src_context",
            insert_filter: "src.target_package_id IS NULL OR dst_target.package_id IS NOT NULL",
        }
        .prepare(tx)?;

        let selections = self.with(&[(":identity", &identity)], |binds| {
            query_ids(
                tx,
                "SELECT DISTINCT selection.selection_id FROM go_context_selections AS selection
                 JOIN go_context_publications AS src ON src.selection_id = selection.selection_id
                 WHERE selection.workspace_id = :src_ws AND selection.lang = :src_lang
                   AND selection.generation = :src_gen AND selection.derivation_identity = :identity
                   AND src.valid_from <= :src_rev AND (src.valid_until IS NULL OR :src_rev < src.valid_until)
                 ORDER BY 1",
                binds,
            )
        })?;
        for source_selection in selections {
            let contexts = self.with(&[(":src_selection", &source_selection)], |binds| {
                query_ids(
                    tx,
                    "SELECT src.context_id FROM go_context_publications AS src
                     WHERE src.selection_id = :src_selection AND src.valid_from <= :src_rev
                       AND (src.valid_until IS NULL OR :src_rev < src.valid_until)
                     ORDER BY 1",
                    binds,
                )
            })?;
            // The collapsed interval would overlap a second live publication.
            let [source_context] = contexts[..] else {
                return Err(StoreError::new(format!(
                    "Go selection {source_selection} has {} publications live at revision {}",
                    contexts.len(),
                    self.slice.revision
                )));
            };
            let dest_selection = self.with(&[(":src_selection", &source_selection)], |binds| {
                selection.run(tx, binds)?;
                Ok(tx.last_insert_rowid())
            })?;
            let dest_context = self.with(
                &[
                    (":src_context", &source_context),
                    (":dst_selection", &dest_selection),
                ],
                |binds| {
                    publication.run(tx, binds)?;
                    Ok(tx.last_insert_rowid())
                },
            )?;
            self.with(
                &[
                    (":src_context", &source_context),
                    (":dst_context", &dest_context),
                ],
                |binds| {
                    for prepared in [&modules, &packages, &files, &imports] {
                        prepared.run(tx, binds)?;
                    }
                    Ok(())
                },
            )?;
        }
        Ok(())
    }

    // ---- Dependency evidence ---------------------------------------------

    /// The dependency evidence set selected at `R`. For Rust, also the
    /// separately owned acquired Cargo configuration set its identity names:
    /// it is found by identity, not through a selection. The selection row is
    /// last.
    fn dependency_evidence(&self) -> Result<()> {
        let tx = self.tx;
        let selected = self.with(&[], |binds| {
            query(
                tx,
                "SELECT sets.set_id, sets.input_digest FROM dependency_evidence_selections AS selection
                 JOIN dependency_evidence_sets AS sets ON sets.set_id = selection.set_id
                 WHERE selection.workspace_id = :src_ws AND selection.lang = :src_lang
                   AND selection.generation = :src_gen AND selection.revision = :src_rev
                   AND sets.reclaiming = 0",
                binds,
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
        })?;
        let Some((source_set, identity)) = selected.into_iter().next() else {
            return Ok(());
        };
        let dest_set = self.copy_evidence_set(source_set)?;
        // The copied set has a fresh id with no external owner or guard. Its
        // destination selection owns it even if the source had a separate owner.
        tx.execute(
            "UPDATE dependency_evidence_sets SET ownership_kind='selection_owned' WHERE set_id=?1",
            [dest_set],
        )?;
        if self.slice.lang == "rust"
            && let Some(acquired) =
                super::super::rust_acquired_cargo_config::acquired_digest(&identity)
        {
            let acquired_identity = format!(
                "{RUST_ACQUIRED_CARGO_CONFIG_FAMILY}:{}",
                lower_hex_string(&acquired)
            );
            let sets = self.with(&[(":identity", &acquired_identity)], |binds| {
                query_ids(
                    tx,
                    "SELECT set_id FROM dependency_evidence_sets
                     WHERE workspace_id = :src_ws AND lang = :src_lang AND generation = :src_gen
                       AND input_digest = :identity AND reclaiming = 0",
                    binds,
                )
            })?;
            for set in sets {
                self.copy_evidence_set(set)?;
            }
        }
        let selection = CopySpec {
            table: "dependency_evidence_selections",
            omit: &[],
            rewrite: &[
                ("workspace_id", ":dst_ws"),
                ("revision", ":dst_rev"),
                ("set_id", ":dst_set"),
            ],
            source_joins: "",
            target_joins: "",
            filter: "src.workspace_id = :src_ws AND src.lang = :src_lang AND src.generation = :src_gen AND src.revision = :src_rev",
            insert_filter: "",
        }
        .prepare(tx)?;
        self.with(&[(":dst_set", &dest_set)], |binds| {
            selection.run(tx, binds).map(drop)
        })
    }

    /// Copy one evidence set and its evidence, locations and gaps; return the
    /// new set id.
    fn copy_evidence_set(&self, source_set: i64) -> Result<i64> {
        let tx = self.tx;
        let dest_set = self.insert_one(
            &CopySpec {
                table: "dependency_evidence_sets",
                omit: &["set_id"],
                rewrite: &[("workspace_id", ":dst_ws")],
                source_joins: "",
                target_joins: "",
                filter: "src.set_id = :src_set",
                insert_filter: "",
            },
            &[(":src_set", &source_set)],
        )?;
        for table in ["dependency_file_evidence", "dependency_file_gaps"] {
            let prepared = CopySpec {
                table,
                omit: &[],
                rewrite: &[("set_id", ":dst_set")],
                source_joins: "",
                target_joins: "",
                filter: "src.set_id = :src_set",
                insert_filter: "",
            }
            .prepare(tx)?;
            self.with(
                &[(":src_set", &source_set), (":dst_set", &dest_set)],
                |binds| prepared.run(tx, binds).map(drop),
            )?;
        }
        Ok(dest_set)
    }
}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;
