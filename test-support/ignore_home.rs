#![allow(dead_code)]

//! Private per-test `HOME` / `XDG_CONFIG_HOME` / Git global-config isolation
//! (#15243).
//!
//! Global git ignore-input capture (`crates/bifrost-core/src/analyzer/project/ignore_inputs.rs`)
//! records directory proxies for `$HOME`, `$XDG_CONFIG_HOME/git`, and global Git
//! config files. When a test inherits a live worker `$HOME`, unrelated file churn
//! inside `$HOME` causes `"ignore input directory changed during capture"`.
//!
//! Two guards share one layout (`<temp>/home`, `<temp>/home/xdg/git`):
//! * [`IsolatedIgnoreHome`] wraps [`IgnoreTestEnvironment`] for in-process tests,
//!   preserving existing `$HOME/.rustup` and `$HOME/.cargo` toolchains when
//!   `RUSTUP_HOME` / `CARGO_HOME` are unset, holding the process-wide lock, and
//!   restoring env vars before removing its temporary directory.
//! * [`IsolatedChildIgnoreHome`] owns a private directory without mutating the
//!   parent process environment and applies the exact same variables (plus
//!   preserved `RUSTUP_HOME` / `CARGO_HOME`) to a spawned [`std::process::Command`].

use std::ffi::{OsStr, OsString};
use std::io;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use brokk_bifrost_core::analyzer::project::IgnoreTestEnvironment;
use tempfile::TempDir;

fn isolated_home_lock() -> MutexGuard<'static, ()> {
    static ISOLATED_HOME_LOCK: Mutex<()> = Mutex::new(());
    ISOLATED_HOME_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn real_home_from_env() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
}

/// Capture implicit `$HOME/.rustup` and `$HOME/.cargo` locations once before
/// any [`IsolatedIgnoreHome`] replaces `HOME` with an empty scratch directory,
/// so rustup/cargo and Rust toolchain discovery keep working on hosts where
/// `RUSTUP_HOME` / `CARGO_HOME` are unset.
///
/// Initializing via `OnceLock` before `IgnoreTestEnvironment::new` mutates
/// `HOME` also lets [`IsolatedChildIgnoreHome::new`] read the preserved paths
/// without acquiring `ISOLATED_HOME_LOCK`, avoiding self-deadlock when a test
/// holds an [`IsolatedIgnoreHome`] and also spawns a child server.
fn preserved_toolchain_env() -> &'static [(&'static str, PathBuf)] {
    static PRESERVED: OnceLock<Vec<(&'static str, PathBuf)>> = OnceLock::new();
    PRESERVED.get_or_init(|| {
        let Some(real_home) = real_home_from_env() else {
            return Vec::new();
        };
        let mut overrides = Vec::new();
        for (var, subdir) in [("RUSTUP_HOME", ".rustup"), ("CARGO_HOME", ".cargo")] {
            let already_set = std::env::var_os(var).is_some_and(|value| !value.is_empty());
            if !already_set {
                let candidate = real_home.join(subdir);
                if candidate.exists() {
                    overrides.push((var, candidate));
                }
            }
        }
        overrides
    })
}

struct RestoredEnvVars(Vec<(&'static str, Option<OsString>)>);

impl Drop for RestoredEnvVars {
    fn drop(&mut self) {
        for (name, value) in &self.0 {
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

/// Process-wide isolated ignore-input home for an in-process test.
pub struct IsolatedIgnoreHome {
    // Drop order is load-bearing:
    // 1. Restore preserved RUSTUP_HOME / CARGO_HOME.
    // 2. Restore HOME / XDG_CONFIG_HOME / GIT_CONFIG_* and release IGNORE_ENV_LOCK.
    // 3. Remove owned temp dir (if any) after env vars are restored.
    // 4. Release ISOLATED_HOME_LOCK last so concurrent readers never see a temp HOME.
    _restored_toolchain: RestoredEnvVars,
    _env: IgnoreTestEnvironment,
    home: PathBuf,
    _temp: Option<TempDir>,
    _outer_lock: MutexGuard<'static, ()>,
}

impl IsolatedIgnoreHome {
    /// Create a fresh private `HOME` / `XDG_CONFIG_HOME` / Git global-config
    /// environment for the lifetime of this guard.
    pub fn new() -> Self {
        let temp = TempDir::new().expect("create isolated ignore home tempdir");
        let home = temp.path().join("home");
        Self::install(home, Some(temp))
    }

    /// Isolate global ignore inputs inside a caller-owned `home` directory
    /// (for tests that manage their own parent `TempDir`, e.g. timestamp aging).
    pub fn in_dir(home: &Path) -> Self {
        Self::install(home.to_path_buf(), None)
    }

    fn install(home: PathBuf, temp: Option<TempDir>) -> Self {
        let outer_lock = isolated_home_lock();
        let preserved = preserved_toolchain_env();
        let env = IgnoreTestEnvironment::new(&home);
        let mut saved = Vec::with_capacity(preserved.len());
        for (name, value) in preserved {
            saved.push((*name, std::env::var_os(name)));
            unsafe {
                std::env::set_var(name, value);
            }
        }
        Self {
            _restored_toolchain: RestoredEnvVars(saved),
            _env: env,
            home,
            _temp: temp,
            _outer_lock: outer_lock,
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn xdg_config_home(&self) -> PathBuf {
        self.home.join("xdg")
    }

    pub fn global_git_ignore(&self) -> PathBuf {
        self.home.join("xdg/git/ignore")
    }

    pub fn global_git_config(&self) -> PathBuf {
        self.home.join(".gitconfig")
    }
}

impl Default for IsolatedIgnoreHome {
    fn default() -> Self {
        Self::new()
    }
}

/// Private ignore-input home for a spawned child process (does not mutate the
/// parent test process's environment).
#[derive(Clone)]
pub struct IsolatedChildIgnoreHome {
    _temp: Arc<TempDir>,
    home: PathBuf,
    preserved_toolchain: &'static [(&'static str, PathBuf)],
}

impl IsolatedChildIgnoreHome {
    pub fn new() -> Self {
        let preserved_toolchain = preserved_toolchain_env();
        let temp = TempDir::new().expect("create isolated child ignore home tempdir");
        let home = temp.path().join("home");
        std::fs::create_dir_all(home.join("xdg/git")).expect("create child xdg/git dir");
        Self {
            _temp: Arc::new(temp),
            home,
            preserved_toolchain,
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Point `command`'s global git ignore/config lookups at this private home
    /// while preserving implicit `$HOME/.rustup` / `$HOME/.cargo` toolchains.
    pub fn apply(&self, command: &mut Command) {
        command
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("xdg"))
            .env("GIT_CONFIG_GLOBAL", self.home.join(".gitconfig"))
            .env("GIT_CONFIG_SYSTEM", self.home.join("system-config"))
            .env("GIT_CONFIG_NOSYSTEM", "0");
        #[cfg(windows)]
        command.env("USERPROFILE", &self.home);
        for (name, path) in self.preserved_toolchain.iter() {
            command.env(name, path);
        }
    }

    /// Wrap an existing `Command` so it inherits this private home and keeps
    /// the directory alive through the lifetime of every spawned child.
    pub fn wrap(self, mut command: Command) -> IsolatedCommand {
        self.apply(&mut command);
        IsolatedCommand {
            command,
            ignore_home: self,
        }
    }
}

impl Default for IsolatedChildIgnoreHome {
    fn default() -> Self {
        Self::new()
    }
}

/// A spawned [`Child`] whose private ignore-input home stays alive until the
/// child handle is dropped.
pub struct IsolatedChild {
    // Drop order is load-bearing: release the child handle before removing the
    // temporary home directory.
    child: Child,
    _ignore_home: IsolatedChildIgnoreHome,
}

impl Deref for IsolatedChild {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl DerefMut for IsolatedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

/// A [`Command`] pre-configured with a private [`IsolatedChildIgnoreHome`].
pub struct IsolatedCommand {
    command: Command,
    ignore_home: IsolatedChildIgnoreHome,
}

impl IsolatedCommand {
    pub fn new(command: Command) -> Self {
        IsolatedChildIgnoreHome::new().wrap(command)
    }

    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.command.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    pub fn env<K, V>(&mut self, key: K, val: V) -> &mut Self
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.env(key, val);
        self
    }

    pub fn env_remove<K: AsRef<OsStr>>(&mut self, key: K) -> &mut Self {
        self.command.env_remove(key);
        self
    }

    pub fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.command.current_dir(dir);
        self
    }

    pub fn stdin<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.command.stdin(cfg);
        self
    }

    pub fn stdout<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.command.stdout(cfg);
        self
    }

    pub fn stderr<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.command.stderr(cfg);
        self
    }

    pub fn spawn(&mut self) -> io::Result<IsolatedChild> {
        let child = self.command.spawn()?;
        Ok(IsolatedChild {
            child,
            _ignore_home: self.ignore_home.clone(),
        })
    }
}

impl Deref for IsolatedCommand {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl DerefMut for IsolatedCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}
