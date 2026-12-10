//! Static census of workspace filesystem reads in production code (#16342, M3a).
//!
//! A tree-backed `Project` (`RevisionImageProject`) has a synthetic root that
//! names no directory. Any production code that probes or reads the ambient
//! disk through `ProjectFile::exists`, `std::fs`, `Path::exists`/`is_file`/
//! `is_dir`, `read_dir`, `metadata`, `symlink_metadata` or `canonicalize` reads
//! the wrong thing for such a project. This test parses every production `.rs`
//! file of the scanned crates with `syn`, counts those operations per
//! (file, enclosing item, pattern), and compares the counts with the checked-in
//! table `workspace_fs_read_census.allowlist.tsv`.
//!
//! A match that is not in the table fails (new leak). A row whose count no
//! longer matches fails, in either direction (ratchet: a removed site cannot
//! leave allowance for a new one). A crate directory that is neither in
//! `SCANNED_CRATES` nor in `UNSCANNED_CRATES` fails. A listed crate that is
//! absent from disk does not: the open-core projection withholds every path it
//! marks private and omits a fully private crate's directory entirely (for
//! example `crates/bifrost-harnesses`), so the projected tree is a subset of
//! the full workspace. Every directory that exists must still be classified,
//! and scanning a listed crate that is missing would panic rather than pass.
//!
//! Rows are keyed by file, enclosing item (`mod::Type::fn`, `<module>` outside
//! any item) and pattern, never by line number, so unrelated edits do not
//! change the table. The category says why the site is allowed:
//!
//! - `HostBoundaryOrCache`: a host operation that is not a project-tree read:
//!   catalog and cache SQLite and sidecars, host root admission and symlink
//!   validation, watchers, private temp roots, extension bundles, Git object
//!   directories and root canonicalization for libgit2 mapping.
//! - `HostExternalInput`: a read of a host input outside the project tree
//!   (JDK, Maven/Gradle caches, `node_modules`, GOROOT, Python environments,
//!   dependency artifacts, configured bundles, host-configured documents).
//!   These replay through `HostExternalContext`, not the tree.
//! - `LiveDiskOnly`: reads that run only for a live-disk (`FilesystemProject`)
//!   project, selected explicitly by the caller, while a tree-backed project
//!   takes a Project-API route in a sibling function (the disk-root semantic
//!   model entry point, the `FilesystemProject` listing walk).
//! - `ProjectHookHandle`: a probe of a handle that the Project itself hands
//!   out (`Project::open_disk_file`); a tree-backed project refuses the open.
//! - `NotAFilesystemRead`: the method name matches but the receiver is not a
//!   filesystem object (a SQL statement, a libgit2 diff file, an in-memory
//!   set).
//!
//! Scope. Scanned: non-test production code. Items and modules gated by
//! `cfg(test)` or `cfg(feature = "test-support")` (and the files they own),
//! `tests/`, `benches/`, `examples/` and `build.rs` are not scanned. In
//! `bifrost-core` only `project.rs` is scanned, and only for `.exists()`.
//! Capability-filesystem (`cap_std`) reads are matched through their method
//! names (`metadata`, `read_dir`); `File::open`-style calls through `cap_std`
//! handles are not matched.
//!
//! Maintenance. Run `BIFROST_BLESS=1 cargo nextest run -p brokk-bifrost-analysis
//! --lib workspace_fs_read_census` (through `mbx`) to rewrite the table: rows
//! whose key still matches keep their category and reason, vanished rows are
//! dropped, new rows get category `Unclassified` and fail the next plain run
//! until someone classifies them. After a migration, run the bless command and
//! review the diff of the table: only removed rows and changed counts are
//! expected.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use syn::visit::Visit;

const ALLOWLIST: &str = include_str!("workspace_fs_read_census.allowlist.tsv");
const ALLOWLIST_PATH: &str = "src/workspace_fs_read_census.allowlist.tsv";

const CATEGORIES: &[&str] = &[
    "HostBoundaryOrCache",
    "HostExternalInput",
    "LiveDiskOnly",
    "ProjectHookHandle",
    "NotAFilesystemRead",
];

/// Crates whose production `src/` is scanned completely.
const SCANNED_CRATES: &[&str] = &[
    "bifrost-analysis",
    "bifrost-mcp",
    "bifrost-runtime",
    "bifrost-tools",
    "bifrost-cpp",
    "bifrost-cpp-analysis",
    "bifrost-csharp",
    "bifrost-csharp-analysis",
    "bifrost-go",
    "bifrost-go-analysis",
    "bifrost-js-ts",
    "bifrost-js-ts-analysis",
    "bifrost-jvm",
    "bifrost-jvm-analysis",
    "bifrost-php",
    "bifrost-php-analysis",
    "bifrost-python",
    "bifrost-python-analysis",
    "bifrost-ruby",
    "bifrost-ruby-analysis",
    "bifrost-rust",
    "bifrost-rust-analysis",
];

/// Crates that are not scanned, with the reason. A new crate directory must be
/// added to one of the two lists.
const UNSCANNED_CRATES: &[(&str, &str)] = &[
    (
        "bifrost-core",
        "owns FilesystemProject and ProjectFile; only project.rs `.exists()` is scanned",
    ),
    (
        "bifrost-store",
        "cache SQLite and store files, not workspace reads",
    ),
    ("bifrost-store-api", "traits and plain data"),
    ("bifrost-semantic", "no workspace filesystem access"),
    ("bifrost-semantic-api", "traits and plain data"),
    (
        "bifrost-semantic-model",
        "model types; no workspace filesystem access",
    ),
    (
        "bifrost-semantic-packs",
        "pack installer and loader reads host pack bundles",
    ),
    ("bifrost-resolution", "no workspace filesystem access"),
    ("bifrost-resolution-api", "traits and plain data"),
    ("bifrost-rql", "no workspace filesystem access"),
    ("bifrost-rql-api", "traits and plain data"),
    ("bifrost-flow", "no workspace filesystem access"),
    ("bifrost-flow-api", "traits and plain data"),
    ("bifrost-flow-lib", "no workspace filesystem access"),
    ("bifrost-policy", "policy engine over analyzer results"),
    ("bifrost-policy-api", "traits and plain data"),
    ("bifrost-harnesses", "benchmark and test harness binaries"),
    (
        "bifrost-language-registry",
        "language table; no filesystem access",
    ),
    (
        "bifrost-python-ext",
        "PyO3 binding that forwards to the host API",
    ),
    ("bifrost-test-macros", "proc macros"),
    ("workspace-hack", "build metadata"),
];

/// Method names that probe or read the filesystem.
const METHODS: &[&str] = &[
    "exists",
    "try_exists",
    "is_file",
    "is_dir",
    "is_symlink",
    "read_dir",
    "metadata",
    "symlink_metadata",
    "canonicalize",
    "read_link",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Gate {
    Production,
    /// Compiled only with `feature = "test-support"` (or under cfg(test)).
    TestSupport,
    TestOnly,
}

/// Evaluate a cfg predicate with `test` and `feature = "test-support"` set as
/// given. Any other atom is assumed enabled, which can only widen the census.
fn cfg_holds(meta: &syn::Meta, test: bool, support: bool) -> bool {
    match meta {
        syn::Meta::Path(path) => !path.is_ident("test") || test,
        syn::Meta::NameValue(pair) => {
            if !pair.path.is_ident("feature") {
                return true;
            }
            match &pair.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(name),
                    ..
                }) if name.value() == "test-support" => support,
                _ => true,
            }
        }
        syn::Meta::List(list) => {
            let children = list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .map(|children| children.into_iter().collect::<Vec<_>>())
                .unwrap_or_default();
            if list.path.is_ident("all") {
                children.iter().all(|child| cfg_holds(child, test, support))
            } else if list.path.is_ident("any") {
                children.iter().any(|child| cfg_holds(child, test, support))
            } else if list.path.is_ident("not") {
                children
                    .first()
                    .is_none_or(|child| !cfg_holds(child, test, support))
            } else {
                true
            }
        }
    }
}

fn gate(attributes: &[syn::Attribute]) -> Gate {
    attributes
        .iter()
        .map(|attribute| {
            let path = attribute.path();
            if path.is_ident("test") {
                return Gate::TestOnly;
            }
            if !path.is_ident("cfg") {
                return Gate::Production;
            }
            let Ok(meta) = attribute.parse_args::<syn::Meta>() else {
                return Gate::Production;
            };
            if cfg_holds(&meta, false, false) {
                Gate::Production
            } else if cfg_holds(&meta, false, true) {
                Gate::TestSupport
            } else {
                Gate::TestOnly
            }
        })
        .max()
        .unwrap_or(Gate::Production)
}

/// Where a pattern was found: (file, enclosing item, pattern).
type Key = (String, String, String);

#[derive(Default)]
struct Scan {
    file: String,
    /// Only these patterns count when set (bifrost-core project.rs).
    only: Option<&'static [&'static str]>,
    /// Local name -> full path of every `use` binding in the file.
    uses: BTreeMap<String, Vec<String>>,
    mods: Vec<String>,
    impls: Vec<String>,
    items: Vec<String>,
    found: BTreeMap<Key, usize>,
    /// Nesting depth of non-production items being visited; nothing is
    /// counted while it is above zero.
    off: usize,
    /// Directory of the file being scanned, for `include!` paths.
    dir: PathBuf,
    /// Out-of-line `mod name;` declarations that are not production, with `#[path]`.
    gated_modules: Vec<(String, Option<String>)>,
    /// Files pulled in by `include!` from non-production items.
    gated_includes: Vec<PathBuf>,
}

impl Scan {
    fn item(&self) -> String {
        let mut parts: Vec<&str> = self.mods.iter().map(String::as_str).collect();
        match (self.impls.last(), self.items.last()) {
            (Some(owner), Some(name)) => {
                parts.push(owner);
                parts.push(name);
            }
            (None, Some(name)) => parts.push(name),
            (Some(owner), None) => parts.push(owner),
            (None, None) => {}
        }
        if parts.is_empty() {
            "<module>".to_owned()
        } else {
            parts.join("::")
        }
    }

    fn note(&mut self, pattern: String) {
        if self.off > 0 {
            return;
        }
        if self
            .only
            .is_some_and(|only| !only.contains(&pattern.as_str()))
        {
            return;
        }
        let key = (self.file.clone(), self.item(), pattern);
        *self.found.entry(key).or_default() += 1;
    }

    /// `std::fs::read` for `fs::read` after `use std::fs;`. A leading `fs`
    /// with no binding is a glob or re-export and is counted as `std::fs`.
    fn note_path(&mut self, path: &syn::Path) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let Some(first) = segments.first() else {
            return;
        };
        let resolved: Vec<String> = match self.uses.get(first) {
            Some(prefix) => prefix
                .iter()
                .cloned()
                .chain(segments[1..].iter().cloned())
                .collect(),
            None if first == "fs" => std::iter::once("std".to_owned())
                .chain(segments.iter().cloned())
                .collect(),
            None => segments,
        };
        if resolved.len() >= 3 && resolved[0] == "std" && resolved[1] == "fs" {
            self.note(resolved.join("::"));
        } else if resolved.len() >= 2
            && matches!(
                resolved[resolved.len() - 2].as_str(),
                "ProjectFile" | "Path" | "PathBuf"
            )
            && METHODS.contains(&resolved[resolved.len() - 1].as_str())
        {
            self.note(format!(".{}()", resolved[resolved.len() - 1]));
        }
    }

    fn collect_use(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.collect_use(&path.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                let ident = name.ident.to_string();
                let mut full = prefix.clone();
                let local = if ident == "self" {
                    full.last().cloned().unwrap_or_default()
                } else {
                    full.push(ident.clone());
                    ident
                };
                self.uses.insert(local, full);
            }
            syn::UseTree::Rename(rename) => {
                let mut full = prefix.clone();
                if rename.ident != "self" {
                    full.push(rename.ident.to_string());
                }
                self.uses.insert(rename.rename.to_string(), full);
            }
            syn::UseTree::Glob(_) => {
                assert!(
                    prefix.as_slice() != ["std", "fs"],
                    "{}: `use std::fs::*` hides filesystem calls from the census; import the names",
                    self.file
                );
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.collect_use(item, prefix);
                }
            }
        }
    }

    /// Visit an item named `name`; its counts are dropped when `attrs` make it
    /// non-production.
    fn in_item(&mut self, attrs: &[syn::Attribute], name: String, body: impl FnOnce(&mut Self)) {
        let off = usize::from(gate(attrs) != Gate::Production);
        self.off += off;
        self.items.push(name);
        body(self);
        self.items.pop();
        self.off -= off;
    }

    /// The `.method` and `fs::name` patterns of a macro body that is not an
    /// expression list, found at token level. Only widens the census.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        use proc_macro2::TokenTree;
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for (index, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Group(group) => self.scan_tokens(group.stream()),
                TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    let after_dot = index > 0
                        && matches!(&trees[index - 1], TokenTree::Punct(p) if p.as_char() == '.');
                    let before_call = matches!(
                        trees.get(index + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    );
                    if after_dot && before_call && METHODS.contains(&name.as_str()) {
                        self.note(format!(".{name}()"));
                    }
                    if name == "fs"
                        && matches!(trees.get(index + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                        && let Some(TokenTree::Ident(function)) = trees.get(index + 3)
                    {
                        self.note(format!("std::fs::{function}"));
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let off = usize::from(gate(&item.attrs) != Gate::Production);
        if item.content.is_none() && (off > 0 || self.off > 0) {
            let path = item
                .attrs
                .iter()
                .find_map(|attribute| match &attribute.meta {
                    syn::Meta::NameValue(syn::MetaNameValue {
                        path,
                        value:
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(path_value),
                                ..
                            }),
                        ..
                    }) if path.is_ident("path") => Some(path_value.value()),
                    _ => None,
                });
            self.gated_modules.push((item.ident.to_string(), path));
        }
        self.off += off;
        self.mods.push(item.ident.to_string());
        syn::visit::visit_item_mod(self, item);
        self.mods.pop();
        self.off -= off;
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.in_item(&item.attrs, item.sig.ident.to_string(), |scan| {
            syn::visit::visit_item_fn(scan, item)
        });
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let off = usize::from(gate(&item.attrs) != Gate::Production);
        let owner = match &*item.self_ty {
            syn::Type::Path(path) => path
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                .unwrap_or_default(),
            _ => "<impl>".to_owned(),
        };
        self.off += off;
        self.impls.push(owner);
        syn::visit::visit_item_impl(self, item);
        self.impls.pop();
        self.off -= off;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.in_item(&item.attrs, item.sig.ident.to_string(), |scan| {
            syn::visit::visit_impl_item_fn(scan, item)
        });
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        let off = usize::from(gate(&item.attrs) != Gate::Production);
        self.off += off;
        self.impls.push(item.ident.to_string());
        syn::visit::visit_item_trait(self, item);
        self.impls.pop();
        self.off -= off;
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.in_item(&item.attrs, item.sig.ident.to_string(), |scan| {
            syn::visit::visit_trait_item_fn(scan, item)
        });
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.in_item(&item.attrs, item.ident.to_string(), |scan| {
            syn::visit::visit_item_const(scan, item)
        });
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.in_item(&item.attrs, item.ident.to_string(), |scan| {
            syn::visit::visit_item_static(scan, item)
        });
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if METHODS.contains(&method.as_str()) {
            self.note(format!(".{method}()"));
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        self.note_path(&path.path);
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.off > 0
            && mac.path.is_ident("include")
            && let Ok(path) = mac.parse_body::<syn::LitStr>()
        {
            self.gated_includes.push(self.dir.join(path.value()));
        }
        match mac.parse_body_with(
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
        ) {
            Ok(args) => {
                for arg in &args {
                    self.visit_expr(arg);
                }
            }
            Err(_) => self.scan_tokens(mac.tokens.clone()),
        }
    }
}

/// Every `.rs` file under `dir`, sorted, skipping test and build directories.
fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
            .map(|entry| entry.expect("directory entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if !matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                    stack.push(path);
                }
            } else if name.ends_with(".rs") && name != "build.rs" {
                out.push(path);
            }
        }
    }
    out.sort();
}

/// The files and directories that non-production `mod name;` declarations of
/// `file` remove from the census.
fn gated_paths(file: &Path, modules: &[(String, Option<String>)]) -> Vec<PathBuf> {
    let dir = file.parent().unwrap();
    let stem = file.file_stem().unwrap().to_string_lossy().into_owned();
    let base = if matches!(stem.as_str(), "mod" | "lib" | "main") {
        dir.to_owned()
    } else {
        dir.join(&stem)
    };
    let mut gated = Vec::new();
    for (name, path) in modules {
        match path {
            Some(path) => {
                let target = dir.join(path);
                if target.file_name().is_some_and(|n| n == "mod.rs")
                    && let Some(parent) = target.parent()
                {
                    gated.push(parent.to_owned());
                }
                gated.push(target);
            }
            None => {
                gated.push(base.join(format!("{name}.rs")));
                gated.push(base.join(name));
            }
        }
    }
    gated
}

/// Scan one file's text. `dir` is the directory its `include!` paths are
/// relative to.
fn scan_source(file: &str, text: &str, only: Option<&'static [&'static str]>, dir: &Path) -> Scan {
    let syntax = syn::parse_file(text).unwrap_or_else(|error| panic!("{file}: parse: {error}"));
    let mut scan = Scan {
        file: file.to_owned(),
        only,
        dir: dir.to_owned(),
        ..Scan::default()
    };
    // `use` bindings are file-wide: collect them first.
    struct Uses<'a>(&'a mut Scan);
    impl<'ast> Visit<'ast> for Uses<'_> {
        fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
            self.0.collect_use(&item.tree, &mut Vec::new());
        }
    }
    Uses(&mut scan).visit_file(&syntax);
    scan.visit_file(&syntax);
    scan
}

fn scan_crate(
    workspace: &Path,
    krate: &str,
    only: Option<&'static [&'static str]>,
    file_filter: Option<&str>,
) -> BTreeMap<Key, usize> {
    let src = workspace.join("crates").join(krate).join("src");
    let mut files = Vec::new();
    source_files(&src, &mut files);
    let mut gated: BTreeSet<PathBuf> = BTreeSet::new();
    let mut per_file: Vec<(PathBuf, BTreeMap<Key, usize>)> = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(workspace)
            .unwrap()
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{relative}: {error}"));
        let scan = scan_source(&relative, &text, only, path.parent().unwrap());
        gated.extend(gated_paths(&path, &scan.gated_modules));
        gated.extend(scan.gated_includes);
        if file_filter.is_none_or(|filter| relative.ends_with(filter)) {
            per_file.push((path, scan.found));
        }
    }
    // A file owned by a non-production `mod name;` or `include!` is not scanned.
    let mut found: BTreeMap<Key, usize> = BTreeMap::new();
    for (path, counts) in per_file {
        if gated
            .iter()
            .any(|gated| path == *gated || path.starts_with(gated))
        {
            continue;
        }
        for (key, count) in counts {
            *found.entry(key).or_default() += count;
        }
    }
    found
}

/// Crate directories on disk that neither list classifies. Unlike set
/// equality, this accepts a tree the open-core projection produced, which
/// omits a fully private crate directory instead of classifying it.
fn unclassified_crate_directories(actual: &BTreeSet<String>) -> Vec<&str> {
    let known: BTreeSet<&str> = SCANNED_CRATES
        .iter()
        .copied()
        .chain(UNSCANNED_CRATES.iter().map(|(name, _)| *name))
        .collect();
    actual
        .iter()
        .map(String::as_str)
        .filter(|name| !known.contains(name))
        .collect()
}

fn scan_workspace() -> BTreeMap<Key, usize> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let mut actual = BTreeSet::new();
    for entry in std::fs::read_dir(workspace.join("crates")).expect("crates dir") {
        let entry = entry.expect("crate entry");
        if entry.path().is_dir() {
            actual.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    let unclassified = unclassified_crate_directories(&actual);
    assert!(
        unclassified.is_empty(),
        "a crate directory is missing from SCANNED_CRATES / UNSCANNED_CRATES: {unclassified:?}"
    );
    /// One crate to scan, the patterns that count, and the one file that counts.
    struct Job {
        krate: &'static str,
        only: Option<&'static [&'static str]>,
        file_filter: Option<&'static str>,
    }
    let jobs: Vec<Job> = SCANNED_CRATES
        .iter()
        .map(|krate| Job {
            krate,
            only: None,
            file_filter: None,
        })
        .chain(std::iter::once(Job {
            krate: "bifrost-core",
            only: Some(&[".exists()"]),
            file_filter: Some("src/analyzer/project.rs"),
        }))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(jobs.len());
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let (next, jobs) = (&next, &jobs);
                scope.spawn(move || {
                    let mut out = Vec::new();
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(job) = jobs.get(index) else {
                            return out;
                        };
                        out.push(scan_crate(workspace, job.krate, job.only, job.file_filter));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect::<Vec<_>>()
    });
    let mut merged: BTreeMap<Key, usize> = BTreeMap::new();
    for found in results {
        for (key, count) in found {
            *merged.entry(key).or_default() += count;
        }
    }
    merged
}

struct Row {
    category: String,
    count: usize,
    reason: String,
}

fn parse_allowlist(text: &str) -> BTreeMap<Key, Row> {
    let mut rows = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.splitn(6, '\t').collect();
        assert_eq!(
            fields.len(),
            6,
            "allowlist line {}: expected category, file, item, pattern, count, reason",
            index + 1
        );
        let count: usize = fields[4]
            .parse()
            .unwrap_or_else(|_| panic!("allowlist line {}: bad count", index + 1));
        let previous = rows.insert(
            (
                fields[1].to_owned(),
                fields[2].to_owned(),
                fields[3].to_owned(),
            ),
            Row {
                category: fields[0].to_owned(),
                count,
                reason: fields[5].to_owned(),
            },
        );
        assert!(
            previous.is_none(),
            "allowlist line {}: duplicate key",
            index + 1
        );
    }
    rows
}

fn render_allowlist(found: &BTreeMap<Key, usize>, old: &BTreeMap<Key, Row>) -> String {
    let mut out = String::from(
        "# Workspace filesystem-read census allowlist (see workspace_fs_read_census.rs).\n\
         # category<TAB>file<TAB>enclosing item<TAB>pattern<TAB>count<TAB>reason\n\
         # Regenerate with BIFROST_BLESS=1; the Unclassified category fails the test.\n",
    );
    for (key, count) in found {
        let (category, reason) = old
            .get(key)
            .map_or(("Unclassified", "new site: classify it"), |row| {
                (row.category.as_str(), row.reason.as_str())
            });
        writeln!(
            out,
            "{category}\t{}\t{}\t{}\t{count}\t{reason}",
            key.0, key.1, key.2
        )
        .unwrap();
    }
    out
}

#[test]
fn production_filesystem_reads_are_classified() {
    let found = scan_workspace();
    let allowlist = parse_allowlist(ALLOWLIST);
    if std::env::var_os("BIFROST_BLESS").is_some() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(ALLOWLIST_PATH);
        std::fs::write(&path, render_allowlist(&found, &allowlist))
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        return;
    }
    let mut problems = Vec::new();
    for (key, count) in &found {
        match allowlist.get(key) {
            None => problems.push(format!(
                "new site (not in the allowlist): {} :: {} :: {} x{count}",
                key.0, key.1, key.2
            )),
            Some(row) if row.count != *count => problems.push(format!(
                "count changed: {} :: {} :: {} allowlist {} actual {count}",
                key.0, key.1, key.2, row.count
            )),
            Some(_) => {}
        }
    }
    for (key, row) in &allowlist {
        if !found.contains_key(key) {
            problems.push(format!(
                "stale row (site removed; delete it): {} :: {} :: {}",
                key.0, key.1, key.2
            ));
        }
        if !CATEGORIES.contains(&row.category.as_str()) {
            problems.push(format!(
                "unknown category {:?}: {} :: {} :: {}",
                row.category, key.0, key.1, key.2
            ));
        }
        if row.reason.trim().is_empty() {
            problems.push(format!("empty reason: {} :: {} :: {}", key.0, key.1, key.2));
        }
    }
    assert!(
        problems.is_empty(),
        "workspace filesystem-read census differs from the allowlist \
         (a tree-backed Project has no ambient disk: read through Project, or classify \
         the site in {ALLOWLIST_PATH}; BIFROST_BLESS=1 rewrites the table):\n{}",
        problems.join("\n")
    );
}

/// The projected public tree omits every crate the policy marks fully private
/// (`crates/bifrost-harnesses` today), so the census must accept a subset of
/// the full workspace while still rejecting a directory neither list names.
#[test]
fn crate_directory_census_accepts_the_projected_public_tree() {
    let full: BTreeSet<String> = SCANNED_CRATES
        .iter()
        .copied()
        .chain(UNSCANNED_CRATES.iter().map(|(name, _)| *name))
        .map(str::to_owned)
        .collect();
    assert!(unclassified_crate_directories(&full).is_empty());

    let mut projected = full.clone();
    assert!(
        projected.remove("bifrost-harnesses"),
        "bifrost-harnesses must stay listed as an unscanned crate"
    );
    assert!(unclassified_crate_directories(&projected).is_empty());

    projected.insert("bifrost-brand-new".to_owned());
    assert_eq!(
        unclassified_crate_directories(&projected),
        ["bifrost-brand-new"]
    );
}

/// The scanner sees aliased `std::fs` calls and method probes, keys them by
/// enclosing item, and drops everything under `cfg(test)`.
#[test]
fn scanner_counts_production_sites_by_enclosing_item() {
    let source = r#"
        use std::fs as disk;
        use std::fs::File;
        struct S;
        impl S {
            fn probe(&self, p: &std::path::Path) -> bool {
                let _ = disk::read(p);
                let _ = File::open(p);
                let _ = std::iter::once(p).filter(|x| Path::is_file(x)).count();
                let _ = [()].iter().map(|_| ProjectFile::exists);
                p.exists() && p.exists() && matches!(p.metadata(), Ok(_))
            }
        }
        #[cfg(test)]
        mod tests {
            fn helper(p: &std::path::Path) { p.is_file(); std::fs::write(p, b""); }
        }
        #[cfg(test)]
        fn gated(p: &std::path::Path) { p.is_dir(); }
    "#;
    let scan = scan_source("x.rs", source, None, Path::new("."));
    let found: Vec<(String, usize)> = scan
        .found
        .iter()
        .map(|((_, item, pattern), count)| (format!("{item} {pattern}"), *count))
        .collect();
    assert_eq!(
        found,
        vec![
            ("S::probe .exists()".to_owned(), 3),
            ("S::probe .is_file()".to_owned(), 1),
            ("S::probe .metadata()".to_owned(), 1),
            ("S::probe std::fs::File::open".to_owned(), 1),
            ("S::probe std::fs::read".to_owned(), 1),
        ]
    );
}
