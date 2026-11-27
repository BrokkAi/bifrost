//! Empty-database templates in the machine cache.
//!
//! Creating an empty Bifrost database means running its whole schema: over a
//! thousand CREATE statements for the analyzer store, and twenty migrations for
//! the semantic-pack catalog. Every disposable store and catalog paid that,
//! which made it the largest fixed cost of an analyzer-backed test. A database
//! file that does not exist yet is instead copied from a template, which the
//! first such database for a schema builds through its ordinary fresh path.
//!
//! Each kind of database is a family. A family's template is named
//! `<family>-template-<version>-<digest>.db`, where the digest covers the
//! family's schema inputs and the SQLite version. A family removes only its
//! own stale templates.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Directory under the machine cache root that holds the templates. A
/// template is machine-wide state, not a workspace cache, so it lives under the
/// machine cache root even when `BIFROST_CACHE_DIR` places a workspace's store
/// elsewhere.
pub const TEMPLATE_DIR_NAME: &str = "store-templates";

/// Another schema's template is removed once it is this old. An age, not the
/// schema, decides: builds of different schemas can run side by side, and each
/// would otherwise remove the other's template and rebuild its own on every
/// database it creates.
const STALE_TEMPLATE_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The template directory, or `None` when this machine has no cache root.
pub fn template_dir() -> Option<PathBuf> {
    crate::gitblob::machine_cache_dir().map(|root| root.join(TEMPLATE_DIR_NAME))
}

/// One family's template for one schema.
pub struct Template {
    family: &'static str,
    file_name: String,
}

impl Template {
    /// `schema_inputs` must cover everything that decides the bytes of an
    /// empty database of this family other than the SQLite library, which is
    /// added here.
    pub fn new(family: &'static str, version: i64, schema_inputs: &[&[u8]]) -> Self {
        let mut hasher = Sha256::new();
        for field in schema_inputs
            .iter()
            .copied()
            .chain([rusqlite::version().as_bytes()])
        {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field);
        }
        let digest = crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into());
        Self {
            family,
            file_name: format!("{}{version}-{digest}.db", family_prefix(family)),
        }
    }

    pub fn file_name(&self) -> &str {
        &self.file_name
    }
}

/// Every file of `family` in the template directory starts with this prefix,
/// including staging files that a crash left behind.
fn family_prefix(family: &str) -> String {
    format!("{family}-template-")
}

/// The name prefix of a publication staging directory in the template directory.
fn staging_prefix(family_prefix: &str) -> String {
    format!("{family_prefix}staging")
}

/// Random characters after a staging directory's prefix, and the one file a
/// publication staging directory holds: the layout the stale sweep recognizes.
const STAGING_RANDOM_LEN: usize = 6;
const STAGED_TEMPLATE_NAME: &str = "template";

/// A fresh staging directory that only its owner can enter, so no other local
/// user can replace its fixed child name before the copy opens it.
fn owner_only_staging_dir(prefix: &str, parent: &Path) -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix).rand_bytes(STAGING_RANDOM_LEN);
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let dir = builder.tempdir_in(parent)?;
    // The creation mode is masked by the umask; a restrictive one such as 0100
    // would leave the owner unable to open the staged child, so set it exactly.
    #[cfg(unix)]
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    Ok(dir)
}

/// Whether `name` is a publication staging directory name: the staging prefix
/// followed by the random suffix publication generates.
fn is_publication_staging_name(name: &str, family_prefix: &str) -> bool {
    name.strip_prefix(&staging_prefix(family_prefix))
        .is_some_and(|suffix| {
            suffix.len() == STAGING_RANDOM_LEN && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// Remove a stale publication staging directory without recursion, and only when
/// it holds exactly the publisher's layout: nothing, or one regular file named
/// `STAGED_TEMPLATE_NAME`. Anything else is not ours and is kept whole. A staging
/// directory another user left behind that this one cannot read is skipped, so
/// it does not stop the sweep of the entries after it.
fn remove_stale_staging_dir(path: &Path) -> std::io::Result<()> {
    let skippable = |error: &std::io::Error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::DirectoryNotEmpty
        )
    };
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries.collect::<std::io::Result<Vec<_>>>(),
        Err(error) => Err(error),
    };
    let entries = match entries {
        Ok(entries) => entries,
        Err(error) if skippable(&error) => return Ok(()),
        Err(error) => return Err(error),
    };
    let staged_only = match entries.as_slice() {
        [] => None,
        [entry]
            if entry.file_name() == STAGED_TEMPLATE_NAME
                && entry.file_type().is_ok_and(|kind| kind.is_file()) =>
        {
            Some(entry.path())
        }
        _ => return Ok(()),
    };
    let removed = match staged_only {
        Some(staged) => std::fs::remove_file(staged).and_then(|()| std::fs::remove_dir(path)),
        None => std::fs::remove_dir(path),
    };
    match removed {
        Err(error) if skippable(&error) => Ok(()),
        result => result,
    }
}

/// A file operation on a template or a seeded database failed.
#[derive(Debug)]
pub struct TemplateIoError {
    pub operation: &'static str,
    pub path: PathBuf,
    pub source: std::io::Error,
}

impl fmt::Display for TemplateIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {}: {}",
            self.operation,
            self.path.display(),
            self.source
        )
    }
}

impl From<TemplateIoError> for String {
    fn from(error: TemplateIoError) -> Self {
        error.to_string()
    }
}

fn io_error(
    operation: &'static str,
    path: &Path,
) -> impl FnOnce(std::io::Error) -> TemplateIoError {
    let path = path.to_path_buf();
    move |source| TemplateIoError {
        operation,
        path,
        source,
    }
}

/// Create a database that does not exist yet by copying its family's template.
///
/// When the template is missing, `build` creates an empty current-schema
/// database at the path it is given, through the family's ordinary fresh
/// path, and that database is published as the template. It is built in
/// `db_path`'s directory, which has passed the caller's filesystem checks;
/// SQLite never opens a file in the template directory. `build` must leave a
/// complete database in the main file, with no WAL to replay.
///
/// Returns whether this call created the database. It returns `false` when the
/// database already exists, when another process created it first, and when
/// there is no template directory.
///
/// Publishing the freshly built database as the family's template is best
/// effort. The database at `db_path` is complete before publication starts, so
/// a machine cache that cannot accept the template must not fail an otherwise
/// writable store or catalog open.
pub fn seed_missing_database<E: From<TemplateIoError>>(
    db_path: &Path,
    template_dir: Option<&Path>,
    template: &Template,
    build: impl FnOnce(&Path) -> Result<(), E>,
) -> Result<bool, E> {
    seed_missing_database_with_finalizer(db_path, template_dir, template, build, |_| Ok(()))
}

/// Complete a private destination after copying/building its reusable template,
/// and before its final name is visible. The template itself stays unchanged.
pub fn seed_missing_database_with_finalizer<E: From<TemplateIoError>>(
    db_path: &Path,
    template_dir: Option<&Path>,
    template: &Template,
    build: impl FnOnce(&Path) -> Result<(), E>,
    finalize: impl FnOnce(&Path) -> Result<(), E>,
) -> Result<bool, E> {
    let Some(template_dir) = template_dir else {
        return Ok(false);
    };
    if db_path
        .try_exists()
        .map_err(io_error("checking", db_path))?
    {
        return Ok(false);
    }
    let parent = db_path
        .parent()
        .expect("a database path has a parent directory");
    // Short names keep the staged path, which SQLite opens, within the length
    // of the old staging file's path: the final name comes from the persist.
    let staging_dir =
        owner_only_staging_dir(".bs", parent).map_err(io_error("staging a database in", parent))?;
    let staged_path = staging_dir.path().join("db");
    let template_path = template_dir.join(template.file_name());
    let staged = tempfile::TempPath::try_from_path(staged_path.clone())
        .map_err(io_error("staging a database in", parent))?;
    match std::fs::copy(&template_path, &staged_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Owner-only, as the tempfile this replaced was: the store and the
            // template published from it keep the mode of this file.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options
                .open(&staged_path)
                .map_err(io_error("staging a database in", parent))?;
            build(&staged)?;
            // The template is a machine-wide optimization. A read-only or
            // otherwise unwritable template directory must not fail an open
            // whose own database directory is writable; keep the built
            // database and report the skipped publication.
            if let Err(error) =
                publish_template(&staged, template_dir, &template_path, template.family)
            {
                eprintln!("Bifrost template publication skipped: {error}");
            }
        }
        Err(error) => return Err(io_error("copying", &template_path)(error).into()),
    }
    finalize(&staged)?;
    match staged.persist_noclobber(db_path) {
        Ok(()) => Ok(true),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(io_error("creating", db_path)(error.error).into()),
    }
}

/// Copy a freshly built database into the template directory as `template`.
fn publish_template(
    built: &Path,
    template_dir: &Path,
    template: &Path,
    family: &str,
) -> Result<(), TemplateIoError> {
    std::fs::create_dir_all(template_dir).map_err(io_error("creating", template_dir))?;
    let family_prefix = family_prefix(family);
    let staging_dir = owner_only_staging_dir(&staging_prefix(&family_prefix), template_dir)
        .map_err(io_error("staging a template in", template_dir))?;
    let staged_path = staging_dir.path().join(STAGED_TEMPLATE_NAME);
    std::fs::copy(built, &staged_path).map_err(io_error("copying", built))?;
    let staged = tempfile::TempPath::try_from_path(staged_path)
        .map_err(io_error("staging a template in", template_dir))?;
    match staged.persist_noclobber(template) {
        Ok(()) => {
            if let Err(error) = remove_stale_templates(template_dir, &family_prefix, template) {
                eprintln!("Bifrost template cleanup skipped: {error}");
            }
            Ok(())
        }
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(io_error("creating", template)(error.error)),
    }
}

fn remove_stale_templates(
    template_dir: &Path,
    family_prefix: &str,
    current: &Path,
) -> Result<(), TemplateIoError> {
    let entries = std::fs::read_dir(template_dir).map_err(io_error("reading", template_dir))?;
    for entry in entries {
        let entry = entry.map_err(io_error("reading", template_dir))?;
        let path = entry.path();
        if path == current
            || !entry
                .file_name()
                .to_string_lossy()
                .starts_with(family_prefix)
        {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_err(io_error("reading", &path))?;
        // A modification time in the future reads as new, not stale.
        if modified.elapsed().unwrap_or_default() < STALE_TEMPLATE_AGE {
            continue;
        }
        // Publication stages each template in its own family-prefixed directory;
        // one left behind by a killed process is stale like a leftover file.
        let removed = if entry
            .file_type()
            .map_err(io_error("reading", &path))?
            .is_dir()
        {
            // Only publication staging directories are ours, and even those are
            // emptied of the staged copy rather than deleted recursively.
            if !is_publication_staging_name(&entry.file_name().to_string_lossy(), family_prefix) {
                continue;
            }
            remove_stale_staging_dir(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match removed {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("removing", &path)(error)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// A publication staging directory left by a killed process is swept like a
    /// stale template file, and it does not stop the sweep of the entries after it.
    #[test]
    #[hardwon(
        "#14838: the stale sweep unlinked files from staging-named directories that held unrelated entries"
    )]
    fn stale_publication_staging_directories_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = family_prefix("fam");
        let stale_dir = dir.path().join(format!("{prefix}stagingAb12Cd"));
        std::fs::create_dir(&stale_dir).unwrap();
        std::fs::write(stale_dir.join(STAGED_TEMPLATE_NAME), b"left behind").unwrap();
        // Not the publisher's layout: the wrong suffix, or another file inside.
        let lookalike_dir = dir.path().join(format!("{prefix}staging-backup"));
        std::fs::create_dir(&lookalike_dir).unwrap();
        let foreign_dir = dir.path().join(format!("{prefix}stagingZz99Yy"));
        std::fs::create_dir(&foreign_dir).unwrap();
        std::fs::write(foreign_dir.join("notes"), b"someone else's").unwrap();
        std::fs::write(foreign_dir.join(STAGED_TEMPLATE_NAME), b"not ours either").unwrap();
        // The staged name as a directory is not the publisher's regular file.
        let nested_dir = dir.path().join(format!("{prefix}stagingQq77Rr"));
        std::fs::create_dir_all(nested_dir.join(STAGED_TEMPLATE_NAME)).unwrap();
        std::fs::write(nested_dir.join(STAGED_TEMPLATE_NAME).join("data"), b"keep").unwrap();
        let stale_file = dir.path().join(format!("{prefix}old"));
        std::fs::write(&stale_file, b"old").unwrap();
        let current = dir.path().join(format!("{prefix}current"));
        std::fs::write(&current, b"current").unwrap();
        let unrelated_dir = dir.path().join(format!("{prefix}backup"));
        std::fs::create_dir(&unrelated_dir).unwrap();
        let old = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() - STALE_TEMPLATE_AGE - Duration::from_secs(60),
        );
        for path in [
            &stale_dir,
            &stale_file,
            &current,
            &unrelated_dir,
            &lookalike_dir,
            &foreign_dir,
            &nested_dir,
        ] {
            filetime::set_file_mtime(path, old).unwrap();
        }

        remove_stale_templates(dir.path(), &prefix, &current).unwrap();

        assert!(!stale_dir.exists());
        assert!(!stale_file.exists());
        assert!(current.exists(), "the current template is kept");
        assert!(unrelated_dir.exists(), "only staging directories are swept");
        assert!(lookalike_dir.exists(), "a non-publisher suffix is kept");
        assert!(
            foreign_dir.join(STAGED_TEMPLATE_NAME).exists() && foreign_dir.join("notes").exists(),
            "a staging-named directory with other files is kept whole"
        );
        assert!(
            nested_dir.join(STAGED_TEMPLATE_NAME).join("data").exists(),
            "a staged name that is a directory is never deleted"
        );
    }

    /// A database built because no template exists stays owner-only, and so
    /// does the template published from it, whatever the process umask.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#14838: a template miss built a store with the process umask, readable by other local users"
    )]
    fn a_database_built_without_a_template_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let template_dir = root.join("templates");
        let db_path = root.join("store.db");
        let template = Template::new("perm", 1, &[b"schema"]);
        let created =
            seed_missing_database::<String>(&db_path, Some(&template_dir), &template, |path| {
                rusqlite::Connection::open(path)
                    .and_then(|conn| conn.execute_batch("CREATE TABLE t(x)"))
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        assert!(created);
        for path in [db_path, template_dir.join(template.file_name())] {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{} has mode {mode:o}", path.display());
        }
    }
}
