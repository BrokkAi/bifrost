//! Reads of the Go provider trees outside the checkout, held to three
//! authorities (#15530).
//!
//! `go list` reads module and standard-library directories that the tree does
//! not pin, and the membership certificate records a digest of each so a replay
//! can tell whether the environment still holds. Those reads follow paths that
//! a repository chooses (the targets of its local `replace` directives) and
//! trees that others can edit (a module cache, an installation). Every read
//! here is relative to a held directory capability and owned by one of:
//!
//! - the checkout: a local `replace` target the checkout contains. Such a
//!   target is in the tree, so it needs no provider read; this module only
//!   refuses one that leaves the checkout, lexically or through a link;
//! - the host toolchain's `GOROOT/src`, for standard-library packages;
//! - the host toolchain's `GOMODCACHE`, for downloaded modules.
//!
//! The host roots are the values of the hardened discovery capture that the
//! build profile hashes (never a new `go env` run), and a repository cannot
//! add one. A path that no authority contains, a name that the current
//! selected inventory does not list, or a link that leaves its module root is
//! a refusal, not an absent file: it never reads the path, and the caller
//! records it so the result is not reused. A recorded name has no authority of
//! its own: replay checks it against the current inventory and host profile
//! before it opens anything, by the same code as capture.
use super::workspace_facts::{
    PROVIDER_ROOTS_MEMBER, PROVIDER_STANDARD_MEMBER, PROVIDER_STATE_MEMBER,
};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::store::go_package_context::go_provider_root;
use brokk_bifrost_core::contained_read::{self, ContainedRoot, NonRegularFile};
use brokk_bifrost_go::build_files::{BuildFileLimits, GoDirective, parse_go_local_paths};
use brokk_bifrost_go::package_discovery::{GoLocalPathDirective, go_manifest_target};
use brokk_bifrost_resolution::store_rust_go_types::GoSelectedProviderPackage;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// The host toolchain's effective GOROOT and GOMODCACHE of one build profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GoHostRoots {
    pub(super) goroot: PathBuf,
    pub(super) gomodcache: PathBuf,
}

/// Why a provider path is not read. A refusal is never an absent file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProviderRefusal {
    /// A local `replace` or workspace `use` the repository selects names a
    /// directory that the checkout does not contain.
    OutsideCheckout {
        directive: &'static str,
        file: PathBuf,
        written: String,
    },
    /// A provider name that no authority contains, or that the current
    /// selected inventory does not list.
    Unauthorized { member: &'static str, name: String },
    /// A link on the path leaves the root it is resolved beneath.
    Escapes { path: PathBuf },
    /// A FIFO, socket, device or directory where a regular file is required.
    NotRegular { path: PathBuf },
}

impl std::fmt::Display for ProviderRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutsideCheckout {
                directive,
                file,
                written,
            } => write!(
                formatter,
                "{directive} {written:?} in {} names a directory outside the checkout",
                file.display()
            ),
            Self::Unauthorized { member, name } => write!(
                formatter,
                "provider read {member} names {name:?}, which is not an authorized \
                 checkout, GOROOT/src or GOMODCACHE path of the selected inventory"
            ),
            Self::Escapes { path } => write!(
                formatter,
                "{} resolves outside the root it is read beneath",
                path.display()
            ),
            Self::NotRegular { path } => {
                write!(formatter, "{} is not a regular file", path.display())
            }
        }
    }
}

/// Why a provider read has no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProviderReadError {
    /// The read was refused; the outcome must not be reused.
    Refused(ProviderRefusal),
    /// An authorized input cannot be read (missing or unreadable). The
    /// membership is then unverifiable, which is not a statement about the
    /// path's authority.
    Unavailable(String),
}

fn classify_io(path: &Path, error: io::Error) -> ProviderReadError {
    if contained_read::refusal(&error).is_some() {
        return ProviderReadError::Refused(ProviderRefusal::Escapes {
            path: path.to_path_buf(),
        });
    }
    if NonRegularFile::is(&error) {
        return ProviderReadError::Refused(ProviderRefusal::NotRegular {
            path: path.to_path_buf(),
        });
    }
    ProviderReadError::Unavailable(format!("{path:?}: {error}"))
}

fn unauthorized(member: &'static str, name: &str) -> ProviderReadError {
    ProviderReadError::Refused(ProviderRefusal::Unauthorized {
        member,
        name: name.to_owned(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Authority {
    Checkout,
    GoRootSrc,
    ModCache,
}

/// Where downloaded and locally replaced module roots may live.
const MODULE_AUTHORITIES: &[Authority] = &[Authority::ModCache, Authority::Checkout];
/// Every module root, including the standard library's.
const ROOT_AUTHORITIES: &[Authority] = &[
    Authority::ModCache,
    Authority::GoRootSrc,
    Authority::Checkout,
];
const STANDARD_AUTHORITIES: &[Authority] = &[Authority::GoRootSrc];

/// The authorities of one request: the checkout, and the host roots of the
/// profile under which the reads are made. Cheap to build; a capability is
/// opened per read, never kept past it.
pub(super) struct ProviderAccess {
    checkout: Option<PathBuf>,
    goroot_src: Option<PathBuf>,
    gomodcache: Option<PathBuf>,
}

/// One opened module root and its lexical spelling.
struct ModuleTree {
    root: PathBuf,
    capability: ContainedRoot,
}

/// `path` relative to `root`, when it is a plain descendant. Lexical only.
fn plain_rel<'p>(
    member: &'static str,
    root: &Path,
    path: &'p Path,
) -> Result<&'p Path, ProviderReadError> {
    match path.strip_prefix(root) {
        Ok(rel)
            if rel
                .components()
                .all(|part| matches!(part, Component::Normal(_))) =>
        {
            Ok(rel)
        }
        _ => Err(unauthorized(member, &path.display().to_string())),
    }
}

impl ModuleTree {
    /// `path` relative to this root, when it is a plain descendant.
    fn rel<'p>(&self, member: &'static str, path: &'p Path) -> Result<&'p Path, ProviderReadError> {
        plain_rel(member, &self.root, path)
    }
}

impl ProviderAccess {
    pub(super) fn new(checkout: Option<&Path>, host: Option<&GoHostRoots>) -> Self {
        let present = |path: &PathBuf| !path.as_os_str().is_empty();
        let goroot = host
            .filter(|host| present(&host.goroot))
            .map(|host| host.goroot.clone());
        let goroot_src = goroot.as_ref().map(|goroot| goroot.join("src"));
        Self {
            checkout: checkout.map(Path::to_path_buf),
            goroot_src,
            gomodcache: host
                .filter(|host| present(&host.gomodcache))
                .map(|host| host.gomodcache.clone()),
        }
    }

    /// The authority that contains `path` lexically, its root, and the plain
    /// remainder below it. The most specific allowed authority wins, a host
    /// root over the checkout that happens to contain it. Nothing is touched.
    fn authority_of<'a>(
        &'a self,
        member: &'static str,
        path: &'a Path,
        allowed: &[Authority],
    ) -> Result<(Authority, &'a Path, &'a Path), ProviderReadError> {
        let candidates = [
            (Authority::Checkout, self.checkout.as_deref()),
            (Authority::GoRootSrc, self.goroot_src.as_deref()),
            (Authority::ModCache, self.gomodcache.as_deref()),
        ];
        let best = candidates
            .into_iter()
            .filter(|(authority, _)| allowed.contains(authority))
            .filter_map(|(authority, base)| {
                let base = base?;
                let rel = path.strip_prefix(base).ok()?;
                Some((authority, base, rel))
            })
            .max_by_key(|(_, base, _)| base.components().count());
        let Some((authority, base, rel)) = best else {
            return Err(unauthorized(member, &path.display().to_string()));
        };
        let plain = rel
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        // A module root is below its cache or checkout, never the cache itself.
        let is_root_itself = rel.as_os_str().is_empty() && authority != Authority::GoRootSrc;
        if !plain || is_root_itself {
            return Err(unauthorized(member, &path.display().to_string()));
        }
        Ok((authority, base, rel))
    }

    /// The capability for the module root `root`: the held host or checkout
    /// root, then one no-follow directory open per component of the remainder.
    /// A repository path is never opened as an anchor of its own.
    fn open_root(
        &self,
        member: &'static str,
        root: &Path,
        allowed: &[Authority],
    ) -> Result<ModuleTree, ProviderReadError> {
        let (authority, base, rel) = self.authority_of(member, root, allowed)?;
        let mut capability = match authority {
            Authority::GoRootSrc => {
                // The host selects GOROOT/src as an authority; distro packages
                // commonly install it as a symlink outside GOROOT itself.
                ContainedRoot::open(base).map_err(|error| classify_io(base, error))?
            }
            Authority::Checkout | Authority::ModCache => {
                ContainedRoot::open(base).map_err(|error| classify_io(base, error))?
            }
        };
        for component in rel.components() {
            let Component::Normal(name) = component else {
                unreachable!("authority_of admits only normal components: {rel:?}");
            };
            capability = capability
                .open_child_dir(name)
                .map_err(|error| classify_io(root, error))?;
        }
        Ok(ModuleTree {
            root: root.to_path_buf(),
            capability,
        })
    }

    fn open_standard_root(&self) -> Result<ModuleTree, ProviderReadError> {
        let Some(goroot_src) = self.goroot_src.as_deref() else {
            return Err(unauthorized(
                PROVIDER_STANDARD_MEMBER,
                "GOROOT/src (the profile has no host GOROOT)",
            ));
        };
        self.open_root(PROVIDER_STANDARD_MEMBER, goroot_src, STANDARD_AUTHORITIES)
    }

    /// Whether one local path the selected configuration names stays in the
    /// checkout. A target in the checkout is in the tree, so it needs no
    /// provider read; one that is missing is the go command's finding, so it is
    /// not a refusal. A target beyond the checkout, lexically or through a
    /// link, is refused before anything of it is opened: it is never a provider
    /// root, whatever else contains its path.
    pub(super) fn check_local_path_directive(
        &self,
        directive: &GoLocalPathDirective,
    ) -> Result<(), ProviderReadError> {
        let Some(checkout_root) = self.checkout.as_deref() else {
            return Err(ProviderReadError::Unavailable(
                "checkout host root is unavailable".to_owned(),
            ));
        };
        let Ok(rel) = directive.target.strip_prefix(checkout_root) else {
            return Err(ProviderReadError::Refused(
                ProviderRefusal::OutsideCheckout {
                    directive: directive.directive,
                    file: directive.file.clone(),
                    written: directive.written.clone(),
                },
            ));
        };
        let checkout = ContainedRoot::open(checkout_root)
            .map_err(|error| classify_io(checkout_root, error))?;
        match checkout.metadata(rel) {
            Ok(_) => {}
            Err(error)
                if contained_read::refusal(&error).is_none()
                    && error.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => return Err(classify_io(&directive.target, error)),
        }
        // The module manifest the go command reads from the target is part of
        // it: a go.mod that is a link out of the checkout, or a FIFO, is
        // refused even when no package is selected from the directory. The
        // open is nonblocking and checks the opened descriptor.
        let manifest = rel.join("go.mod");
        let file = match checkout.open_file(&manifest) {
            Ok(file) => file,
            Err(error)
                if contained_read::refusal(&error).is_none()
                    && error.kind() == io::ErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => return Err(classify_io(&directive.target.join("go.mod"), error)),
        };
        if directive.directive != "use" {
            return Ok(());
        }
        // The go command reads the manifest of a workspace member and applies
        // its `replace` directives, whatever package is selected from it, and
        // the selected configuration records that manifest under the path it
        // has after links, not under the `use` spelling. So the member's own
        // local targets are checked here, both as the manifest's directory is
        // spelled and as it resolves through the checkout's links.
        let manifest_path = directive.target.join("go.mod");
        let limits = BuildFileLimits::default();
        let mut bytes = Vec::new();
        file.take(limits.max_bytes as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| classify_io(&manifest_path, error))?;
        let unavailable = |reason: String| ProviderReadError::Unavailable(reason);
        if bytes.len() > limits.max_bytes {
            return Err(unavailable(format!(
                "{manifest_path:?} exceeds {} bytes",
                limits.max_bytes
            )));
        }
        let source = String::from_utf8(bytes)
            .map_err(|error| unavailable(format!("{manifest_path:?}: {error}")))?;
        let entries = parse_go_local_paths(&source, &limits, || false).map_err(|issues| {
            unavailable(format!(
                "invalid Go build file {manifest_path:?}: {issues:?}"
            ))
        })?;
        let resolved = checkout
            .resolve_contained_path(rel)
            .map_err(|error| classify_io(&directive.target, error))?;
        let mut bases = vec![directive.target.clone()];
        if resolved != rel {
            bases.push(checkout_root.join(&resolved));
        }
        for entry in &entries {
            let GoDirective::Replace {
                source,
                local: true,
                ..
            } = &entry.directive
            else {
                continue;
            };
            for base in &bases {
                let target = go_manifest_target(base, &source.value).ok_or_else(|| {
                    unavailable(format!(
                        "{manifest_path:?} replaces with {:?}, which this host cannot spell as a directory",
                        source.value
                    ))
                })?;
                self.check_local_path_directive(&GoLocalPathDirective {
                    directive: "replace",
                    file: manifest.clone(),
                    written: source.value.clone(),
                    target,
                })?;
            }
        }
        Ok(())
    }
}

/// Tree-backed counterpart of [`ProviderAccess::check_local_path_directive`].
///
/// A tree-backed project's `root()` is a synthetic path and its manifests live
/// in the object database rather than on the live host checkout. Validate
/// containment against `project.root()`, reject symlinks/non-regular manifests
/// via `project.path_kind`, and for `go.work` `use` directives read the member
/// `go.mod` through `project` to verify its local `replace` directives too.
pub(super) fn check_local_path_directive_in_project(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    directive: &GoLocalPathDirective,
) -> Result<(), ProviderReadError> {
    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

    let project_root = project.root();
    let Ok(rel) = directive.target.strip_prefix(project_root) else {
        return Err(ProviderReadError::Refused(
            ProviderRefusal::OutsideCheckout {
                directive: directive.directive,
                file: directive.file.clone(),
                written: directive.written.clone(),
            },
        ));
    };
    match project.path_kind(rel) {
        WorkspacePathKind::Absent => return Ok(()),
        WorkspacePathKind::Refused => {
            return Err(ProviderReadError::Refused(ProviderRefusal::Escapes {
                path: directive.target.clone(),
            }));
        }
        WorkspacePathKind::Indeterminate => {
            return Err(ProviderReadError::Unavailable(format!(
                "{} is unavailable in the pinned tree",
                rel.display()
            )));
        }
        WorkspacePathKind::Directory | WorkspacePathKind::File | WorkspacePathKind::Other => {}
    }
    let manifest = rel.join("go.mod");
    let manifest_path = directive.target.join("go.mod");
    match project.path_kind(&manifest) {
        WorkspacePathKind::Absent => return Ok(()),
        WorkspacePathKind::Refused => {
            return Err(ProviderReadError::Refused(ProviderRefusal::Escapes {
                path: manifest_path,
            }));
        }
        WorkspacePathKind::Directory | WorkspacePathKind::Other => {
            return Err(ProviderReadError::Refused(ProviderRefusal::NotRegular {
                path: manifest_path,
            }));
        }
        WorkspacePathKind::Indeterminate => {
            return Err(ProviderReadError::Unavailable(format!(
                "{} is unavailable in the pinned tree",
                manifest.display()
            )));
        }
        WorkspacePathKind::File => {}
    }
    if directive.directive != "use" {
        return Ok(());
    }
    let limits = BuildFileLimits::default();
    let unavailable = ProviderReadError::Unavailable;
    let file = ProjectFile::new(project_root.to_path_buf(), manifest.clone());
    let snapshot = project
        .read_file_snapshot(&file)
        .map_err(|error| unavailable(format!("{manifest_path:?}: {error}")))?;
    let bytes = snapshot.bytes();
    if bytes.len() > limits.max_bytes {
        return Err(unavailable(format!(
            "{manifest_path:?} exceeds {} bytes",
            limits.max_bytes
        )));
    }
    let source = std::str::from_utf8(bytes)
        .map_err(|error| unavailable(format!("{manifest_path:?}: {error}")))?;
    let entries = parse_go_local_paths(source, &limits, || false).map_err(|issues| {
        unavailable(format!(
            "invalid Go build file {manifest_path:?}: {issues:?}"
        ))
    })?;
    for entry in &entries {
        let GoDirective::Replace {
            source,
            local: true,
            ..
        } = &entry.directive
        else {
            continue;
        };
        let target = go_manifest_target(&directive.target, &source.value).ok_or_else(|| {
            unavailable(format!(
                "{manifest_path:?} replaces with {:?}, which this host cannot spell as a directory",
                source.value
            ))
        })?;
        check_local_path_directive_in_project(
            project,
            &GoLocalPathDirective {
                directive: "replace",
                file: manifest.clone(),
                written: source.value.clone(),
                target,
            },
        )?;
    }
    Ok(())
}

/// The provider packages of the selected domains that a read may name.
pub(super) struct ProviderInventory {
    standard: HashSet<Box<str>>,
    /// The module root of each module package directory; `None` when rows
    /// disagree about it, as two domains can for one directory.
    module_roots: HashMap<Box<str>, Option<Box<str>>>,
    roots: HashSet<Box<str>>,
    roots_complete: bool,
}

impl ProviderInventory {
    pub(super) fn new(packages: Vec<GoSelectedProviderPackage>) -> Self {
        let mut inventory = Self {
            standard: HashSet::new(),
            module_roots: HashMap::new(),
            roots: HashSet::new(),
            roots_complete: true,
        };
        for package in packages {
            match go_provider_root(
                &package.directory,
                &package.import_path,
                package.module_path.as_deref(),
            ) {
                Some(root) => {
                    inventory.roots.insert(root.clone());
                    if package.kind == "module" {
                        inventory
                            .module_roots
                            .entry(package.directory.clone().into())
                            .and_modify(|existing| {
                                if existing.as_deref() != Some(&*root) {
                                    *existing = None;
                                }
                            })
                            .or_insert(Some(root));
                    }
                }
                // A root that cannot be derived from a recorded package never
                // occurs for a provider `go list` read, but nothing proves that
                // for every toolchain output, so it is a gap and never an
                // empty set of roots.
                None => {
                    inventory.roots_complete = false;
                    if package.kind == "module" {
                        inventory
                            .module_roots
                            .insert(package.directory.clone().into(), None);
                    }
                }
            }
            if package.kind == "standard" {
                inventory.standard.insert(package.directory.into());
            }
        }
        inventory
    }

    /// The sorted module roots, or `None` when one cannot be derived.
    pub(super) fn roots(&self) -> Option<Vec<Box<str>>> {
        self.roots_complete.then(|| {
            let mut roots = self.roots.iter().cloned().collect::<Vec<_>>();
            roots.sort();
            roots
        })
    }

    fn module_root(&self, directory: &str) -> Option<Box<str>> {
        self.module_roots
            .get(directory)
            .and_then(|root| root.clone())
    }
}

/// The state of the module package directories `go list` read outside the
/// checkout (external modules and local replacements): everything an edit could
/// change in what the tool reports for them. Per package directory that is its
/// whole subtree, because a `//go:embed` pattern can name files in
/// subdirectories (`//go:embed assets/*`), and the tool reports a missing or
/// empty match as a package error, which decides the package's completeness. The
/// recorded discovery rows do not keep the patterns or the matched files, so
/// nothing narrower than the subtree is known to be sufficient.
///
/// Each file is read once even when package directories overlap (a parent
/// package directory and its subpackage directories), in sorted path order.
/// Per file:
///
/// - a regular file contributes its name and its full bytes, so the Go files
///   (package name, imports, errors), the C, assembly and header files (build
///   constraints) and the embed targets are all covered;
/// - a test file (`*_test.go`) contributes name and length only, because it is
///   not part of what the tool lists for a dependency;
/// - a symlink contributes its target text, plus the bytes of the file it names
///   when that is a regular file, because the tool reads symlinked Go files and,
///   with `embedfollowsymlinks`, embeds them. The target is resolved beneath
///   the module root: a link that leaves it is a refusal, as is a link to
///   anything but a file or directory.
///
/// The walk does not enter a subdirectory that holds its own `go.mod`: that is a
/// different module, and the tool refuses an embed pattern that crosses into
/// it. Only the subdirectory's name is recorded, so adding or removing the
/// boundary changes the answer. Every directory the walk enters is recorded
/// by path too, so adding an empty directory changes the answer: an embed
/// pattern that matches it makes the tool report that it contains no
/// embeddable files. It does not enter `.git`, `.hg`, `.bzr` and `.svn`, which
/// the tool refuses to embed from, and it never descends through a directory
/// link. A module cache directory never changes once extracted, so a change
/// here is a modified cache or an edited replacement. The module metadata that
/// lies outside the package directories is [`provider_roots_answer`].
///
/// Every directory is authorized, lexically and against the inventory, before
/// any module root is opened, and one module root is open at a time. Each name must be a module package directory of the
/// current inventory, below its module root, below the checkout or the module
/// cache.
pub(super) fn provider_module_trees_answer(
    access: &ProviderAccess,
    inventory: &ProviderInventory,
    directories: &[Box<str>],
) -> Result<StableDigest, ProviderReadError> {
    // Authorize the whole group lexically, against the inventory and the
    // authorities, before any directory is opened: no descriptor is held, and
    // none is opened, for a name that fails.
    let mut by_root: BTreeMap<Box<str>, Vec<&Box<str>>> = BTreeMap::new();
    for directory in directories {
        let root = inventory
            .module_root(directory)
            .ok_or_else(|| unauthorized(PROVIDER_STATE_MEMBER, directory))?;
        access.authority_of(PROVIDER_STATE_MEMBER, Path::new(&*root), MODULE_AUTHORITIES)?;
        plain_rel(
            PROVIDER_STATE_MEMBER,
            Path::new(&*root),
            Path::new(&**directory),
        )?;
        by_root.entry(root).or_default().push(directory);
    }

    let mut hash =
        brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(b"go-provider-state-v4");
    for directory in directories {
        hash.value(directory.as_bytes());
    }
    // One module root is open at a time, so a graph of any size needs one
    // descriptor. The walk's results are sorted below, so the order roots are
    // visited in does not reach the digest.
    let mut files: Vec<(PathBuf, Box<str>)> = Vec::new();
    let mut boundaries: Vec<PathBuf> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    for (root, root_directories) in &by_root {
        let tree = access.open_root(
            PROVIDER_STATE_MEMBER,
            Path::new(&**root),
            MODULE_AUTHORITIES,
        )?;
        for directory in root_directories {
            let mut stack = vec![PathBuf::from(&***directory)];
            while let Some(current) = stack.pop() {
                if !visited.insert(current.clone()) {
                    continue;
                }
                let rel = tree.rel(PROVIDER_STATE_MEMBER, &current)?;
                let entries = tree
                    .capability
                    .read_dir(rel)
                    .map_err(|error| classify_io(&current, error))?;
                for (name, file_type) in entries {
                    let path = current.join(&name);
                    if !file_type.is_dir() {
                        // Regular files and symlinks. Sockets and devices cannot
                        // be embedded or compiled.
                        if file_type.is_file() || file_type.is_symlink() {
                            files.push((path, root.clone()));
                        }
                        continue;
                    }
                    if matches!(
                        name.as_encoded_bytes(),
                        b".git" | b".hg" | b".bzr" | b".svn"
                    ) {
                        continue;
                    }
                    match tree.capability.metadata(&rel.join(&name).join("go.mod")) {
                        Ok(_) => boundaries.push(path),
                        Err(error)
                            if contained_read::refusal(&error).is_none()
                                && error.kind() == io::ErrorKind::NotFound =>
                        {
                            stack.push(path)
                        }
                        Err(error) => return Err(classify_io(&path, error)),
                    }
                }
            }
        }
    }
    files.sort();
    files.dedup();
    boundaries.sort();
    boundaries.dedup();
    let mut entered: Vec<PathBuf> = visited.into_iter().collect();
    entered.sort();
    hash.value(b"directories");
    for directory in &entered {
        hash.value(directory.as_os_str().as_encoded_bytes());
    }
    hash.value(b"module-boundaries");
    for boundary in &boundaries {
        hash.value(boundary.as_os_str().as_encoded_bytes());
    }
    hash.value(b"files");
    let mut open: Option<(Box<str>, ModuleTree)> = None;
    for (path, root) in &files {
        if open.as_ref().is_none_or(|(held, _)| held != root) {
            // Release the previous root's descriptor before opening the next.
            drop(open.take());
            open = Some((
                root.clone(),
                access.open_root(
                    PROVIDER_STATE_MEMBER,
                    Path::new(&**root),
                    MODULE_AUTHORITIES,
                )?,
            ));
        }
        let (_, tree) = open.as_ref().expect("the tree of this root is open");
        let rel = tree.rel(PROVIDER_STATE_MEMBER, path)?;
        hash.value(path.as_os_str().as_encoded_bytes());
        let is_link = tree
            .capability
            .symlink_metadata(rel)
            .map_err(|error| classify_io(path, error))?
            .file_type()
            .is_symlink();
        if is_link {
            hash.value(&[1]);
            hash.value(
                tree.capability
                    .read_link(rel)
                    .map_err(|error| classify_io(path, error))?
                    .as_os_str()
                    .as_encoded_bytes(),
            );
        } else {
            hash.value(&[0]);
        }
        // Metadata follows links that stay in the module root: a linked file is
        // the file it names. A broken link or a link to a directory has no
        // content to read.
        match tree.capability.metadata(rel) {
            Ok(metadata) if metadata.is_file() => {
                let mut file = tree
                    .capability
                    .open_file(rel)
                    .map_err(|error| classify_io(path, error))?;
                let length = file
                    .metadata()
                    .map_err(|error| classify_io(path, error))?
                    .len();
                hash.value(&[1]);
                hash.value(&length.to_le_bytes());
                if !path.as_os_str().as_encoded_bytes().ends_with(b"_test.go") {
                    let mut bytes = Vec::new();
                    file.read_to_end(&mut bytes)
                        .map_err(|error| classify_io(path, error))?;
                    hash.value(&bytes);
                }
            }
            Ok(metadata) if metadata.is_dir() => hash.value(&[0]),
            // A FIFO, socket or device, or a link to one, certifies nothing.
            Ok(_) => {
                return Err(ProviderReadError::Refused(ProviderRefusal::NotRegular {
                    path: path.clone(),
                }));
            }
            Err(error)
                if contained_read::refusal(&error).is_none()
                    && error.kind() == io::ErrorKind::NotFound =>
            {
                hash.value(&[0])
            }
            Err(error) => return Err(classify_io(path, error)),
        }
    }
    Ok(StableDigest::from_array(hash.finish()))
}

/// The state of the standard-library package directories `go list` read: for
/// each directory, its regular files' names and lengths, and the full bytes of
/// every regular file that is not a test file. Only the files directly in the
/// directory are read, not its subtree, unlike [`provider_module_trees_answer`]:
/// the standard library's contents are pinned by the toolchain identity the
/// profile already covers (GOROOT and GOVERSION from `go env`), so a change here
/// is a different toolchain or a modified installation, and the standard
/// library's embed targets are not a way for an edit to go unnoticed. Every
/// read is beneath `GOROOT/src` of the profile's host roots; a link that leaves
/// it, or one to a FIFO, socket or device, is a refusal. A directory or file
/// that cannot be read is unavailable.
pub(super) fn provider_standard_directories_answer(
    access: &ProviderAccess,
    inventory: &ProviderInventory,
    directories: &[Box<str>],
) -> Result<StableDigest, ProviderReadError> {
    for directory in directories {
        if !inventory.standard.contains(&**directory) {
            return Err(unauthorized(PROVIDER_STANDARD_MEMBER, directory));
        }
    }
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-provider-standard-v1",
    );
    if directories.is_empty() {
        return Ok(StableDigest::from_array(hash.finish()));
    }
    let tree = access.open_standard_root()?;
    let mut listed = Vec::with_capacity(directories.len());
    for directory in directories {
        let path = Path::new(&**directory);
        listed.push((directory, path, tree.rel(PROVIDER_STANDARD_MEMBER, path)?));
    }
    for (directory, path, rel) in listed {
        let entries = tree
            .capability
            .read_dir(rel)
            .map_err(|error| classify_io(path, error))?;
        let mut files = Vec::new();
        for (name, file_type) in entries {
            let entry_rel = rel.join(&name);
            let entry_path = path.join(&name);
            // Metadata follows links that stay beneath GOROOT/src: a linked
            // file is the file it names.
            let metadata = tree
                .capability
                .metadata(&entry_rel)
                .map_err(|error| classify_io(&entry_path, error))?;
            if file_type.is_symlink() && !metadata.is_file() && !metadata.is_dir() {
                return Err(ProviderReadError::Refused(ProviderRefusal::NotRegular {
                    path: entry_path,
                }));
            }
            if metadata.is_file() {
                files.push((name, entry_rel, entry_path));
            }
        }
        files.sort();
        hash.value(directory.as_bytes());
        for (name, entry_rel, entry_path) in files {
            let mut file = tree
                .capability
                .open_file(&entry_rel)
                .map_err(|error| classify_io(&entry_path, error))?;
            let length = file
                .metadata()
                .map_err(|error| classify_io(&entry_path, error))?
                .len();
            let name = name.as_encoded_bytes();
            hash.value(name);
            hash.value(&length.to_le_bytes());
            if !name.ends_with(b"_test.go") {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|error| classify_io(&entry_path, error))?;
                hash.value(&bytes);
            }
        }
    }
    Ok(StableDigest::from_array(hash.finish()))
}

/// The module metadata `go list` read for each recorded module root (the root of
/// a module cache entry, of a local replacement the checkout contains, or
/// `GOROOT/src`): the full bytes of `go.mod`, which decides the required Go
/// version, the requirements and the replacements the tool applies to the
/// module's packages, and of `go.sum` when present, which the tool checks module
/// content against. The root lies outside every package directory when only a
/// subpackage is imported, so [`provider_module_trees_answer`] does not see it.
/// Both files are opened through the module root's capability, with a
/// nonblocking open and a check of the opened descriptor, so a FIFO at either
/// is a refusal and never a wait. `go.mod` is required: a root without one is
/// unavailable. Only a contained `NotFound` makes `go.sum` absent.
///
/// A local `replace` target outside the checkout is never a root here: the
/// capture refuses it first, see [`ProviderAccess::check_local_path_directive`].
pub(super) fn provider_roots_answer(
    access: &ProviderAccess,
    inventory: &ProviderInventory,
    roots: &[Box<str>],
) -> Result<StableDigest, ProviderReadError> {
    for root in roots {
        if !inventory.roots.contains(&**root) {
            return Err(unauthorized(PROVIDER_ROOTS_MEMBER, root));
        }
    }
    // Every root is authorized before the first one is opened.
    for root in roots {
        access.authority_of(PROVIDER_ROOTS_MEMBER, Path::new(&**root), ROOT_AUTHORITIES)?;
    }
    let mut hash =
        brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(b"go-provider-roots-v2");
    for root in roots {
        // One root is open at a time.
        let tree = access.open_root(PROVIDER_ROOTS_MEMBER, Path::new(&**root), ROOT_AUTHORITIES)?;
        hash.value(root.as_bytes());
        let go_mod = tree.root.join("go.mod");
        hash.value(
            &tree
                .capability
                .read(Path::new("go.mod"))
                .map_err(|error| classify_io(&go_mod, error))?,
        );
        match tree.capability.read(Path::new("go.sum")) {
            Ok(sum) => {
                hash.value(&[1]);
                hash.value(&sum);
            }
            Err(error)
                if contained_read::refusal(&error).is_none()
                    && error.kind() == io::ErrorKind::NotFound =>
            {
                hash.value(&[0])
            }
            Err(error) => return Err(classify_io(&tree.root.join("go.sum"), error)),
        }
    }
    Ok(StableDigest::from_array(hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use brokk_bifrost_test_macros::hardwon;

    /// A host with a GOROOT and a GOMODCACHE, a checkout, and a directory
    /// that none of them contains.
    struct Layout {
        _temporary: tempfile::TempDir,
        checkout: PathBuf,
        goroot: PathBuf,
        gomodcache: PathBuf,
        outside: PathBuf,
    }

    fn layout() -> Layout {
        let temporary = tempfile::tempdir().unwrap();
        // Spelled as a project root is: canonical, and on Windows without the
        // verbatim prefix, as `FilesystemProject` and the directive targets
        // spell it.
        let base = temporary.path().canonicalize().unwrap().normalize();
        let layout = Layout {
            checkout: base.join("checkout"),
            goroot: base.join("goroot"),
            gomodcache: base.join("gomodcache"),
            outside: base.join("outside"),
            _temporary: temporary,
        };
        for directory in [
            layout.checkout.join("app"),
            layout.goroot.join("src/fmt"),
            layout.gomodcache.join("example.com/dep@v1.0.0/sub"),
            layout.outside.clone(),
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(layout.outside.join("go.mod"), "module outside\n").unwrap();
        std::fs::write(layout.outside.join("go.sum"), "outside\n").unwrap();
        std::fs::write(layout.outside.join("outside.go"), "package outside\n").unwrap();
        let module = layout.gomodcache.join("example.com/dep@v1.0.0");
        std::fs::write(module.join("go.mod"), "module example.com/dep\n").unwrap();
        std::fs::write(module.join("dep.go"), "package dep\n").unwrap();
        std::fs::write(module.join("sub/sub.go"), "package sub\n").unwrap();
        std::fs::write(layout.goroot.join("src/go.mod"), "module std\n").unwrap();
        std::fs::write(layout.goroot.join("src/fmt/print.go"), "package fmt\n").unwrap();
        layout
    }

    impl Layout {
        fn access(&self) -> ProviderAccess {
            ProviderAccess::new(
                Some(&self.checkout),
                Some(&GoHostRoots {
                    goroot: self.goroot.clone(),
                    gomodcache: self.gomodcache.clone(),
                }),
            )
        }

        fn module(&self) -> PathBuf {
            self.gomodcache.join("example.com/dep@v1.0.0")
        }

        fn inventory(&self) -> ProviderInventory {
            let package =
                |kind: &str, directory: PathBuf, import_path: &str, module: Option<&str>| {
                    GoSelectedProviderPackage {
                        kind: kind.into(),
                        directory: directory.to_str().unwrap().into(),
                        import_path: import_path.into(),
                        module_path: module.map(Into::into),
                    }
                };
            ProviderInventory::new(vec![
                package(
                    "module",
                    self.module(),
                    "example.com/dep",
                    Some("example.com/dep"),
                ),
                package(
                    "module",
                    self.module().join("sub"),
                    "example.com/dep/sub",
                    Some("example.com/dep"),
                ),
                package("standard", self.goroot.join("src/fmt"), "fmt", None),
            ])
        }
    }

    fn names(paths: &[PathBuf]) -> Vec<Box<str>> {
        paths
            .iter()
            .map(|path| path.to_str().unwrap().into())
            .collect()
    }

    fn refused(result: Result<StableDigest, ProviderReadError>) -> ProviderRefusal {
        match result {
            Err(ProviderReadError::Refused(refusal)) => refusal,
            other => panic!("expected a refusal: {other:?}"),
        }
    }

    /// The three reads over a downloaded module, the standard library and the
    /// module roots, each of which must notice an edit beneath its authority.
    #[test]
    fn downloaded_module_and_standard_reads_notice_edits_beneath_their_roots() {
        let layout = layout();
        let access = layout.access();
        let inventory = layout.inventory();
        let module = names(&[layout.module(), layout.module().join("sub")]);
        let standard = names(&[layout.goroot.join("src/fmt")]);
        let roots = inventory.roots().unwrap();
        let mut expected_roots = names(&[layout.goroot.join("src"), layout.module()]);
        expected_roots.sort();
        assert_eq!(
            roots, expected_roots,
            "the standard root and the module root"
        );
        let all = |access: &ProviderAccess| {
            (
                provider_module_trees_answer(access, &inventory, &module).unwrap(),
                provider_standard_directories_answer(access, &inventory, &standard).unwrap(),
                provider_roots_answer(access, &inventory, &roots).unwrap(),
            )
        };
        let before = all(&access);
        assert_eq!(before, all(&access));

        let edit = |path: PathBuf, text: &str| std::fs::write(path, text).unwrap();
        // Each edit keeps every length, and must move exactly the read that
        // covers it.
        edit(layout.module().join("dep.go"), "package xxx\n");
        let after = all(&access);
        assert_ne!(before.0, after.0);
        assert_eq!((before.1, before.2), (after.1, after.2));
        edit(layout.module().join("go.mod"), "module example.com/xxx\n");
        let moved = all(&access);
        assert_ne!(after.2, moved.2);
        edit(layout.goroot.join("src/fmt/print.go"), "package xxx\n");
        assert_ne!(moved.1, all(&access).1);
        // go.sum appearing is module metadata too.
        edit(layout.module().join("go.sum"), "");
        assert_ne!(moved.2, all(&access).2);
    }

    /// A package in a downloaded module that embeds `assets/*` and builds with a
    /// header, next to a nested module that the embed cannot reach (#11607,
    /// where these reads were first pinned on a replacement outside the
    /// checkout).
    #[test]
    #[hardwon(
        "#11607: an embed target, a header or a nested module boundary in a provider directory left the Go provider-state answer unchanged"
    )]
    fn embed_targets_headers_and_nested_modules_move_the_tree_answer() {
        let layout = layout();
        let access = layout.access();
        let inventory = layout.inventory();
        let module = layout.module();
        std::fs::create_dir_all(module.join("assets")).unwrap();
        std::fs::create_dir_all(module.join("nested")).unwrap();
        std::fs::write(
            module.join("dep.go"),
            "package dep\nimport \"embed\"\n//go:embed assets/*\nvar Assets embed.FS\n",
        )
        .unwrap();
        std::fs::write(module.join("dep.h"), "#define DEP 1\n").unwrap();
        std::fs::write(module.join("assets/a.txt"), "a\n").unwrap();
        std::fs::write(
            module.join("nested/go.mod"),
            "module example.com/dep/nested\n\ngo 1.23\n",
        )
        .unwrap();
        std::fs::write(module.join("nested/inner.txt"), "one\n").unwrap();
        let directories = names(std::slice::from_ref(&module));
        let digest = || provider_module_trees_answer(&access, &inventory, &directories).unwrap();
        let base = digest();
        assert_eq!(base, digest());

        // A header the tool reads for build constraints, with the length kept.
        std::fs::write(module.join("dep.h"), "#define DEP 2\n").unwrap();
        assert_ne!(base, digest());
        std::fs::write(module.join("dep.h"), "#define DEP 1\n").unwrap();
        assert_eq!(base, digest());
        // A new file the pattern matches, and the only match removed.
        std::fs::write(module.join("assets/b.txt"), "b\n").unwrap();
        assert_ne!(base, digest());
        std::fs::remove_file(module.join("assets/b.txt")).unwrap();
        assert_eq!(base, digest());
        std::fs::remove_file(module.join("assets/a.txt")).unwrap();
        assert_ne!(base, digest());
        std::fs::write(module.join("assets/a.txt"), "a\n").unwrap();
        assert_eq!(base, digest());
        // An empty directory the pattern matches: the tool reports that it
        // contains no embeddable files.
        std::fs::create_dir(module.join("assets/empty")).unwrap();
        assert_ne!(base, digest());
        std::fs::remove_dir(module.join("assets/empty")).unwrap();
        assert_eq!(base, digest());
        // A nested module is a different module: its files are not read, its
        // boundary is.
        std::fs::write(module.join("nested/inner.txt"), "two\n").unwrap();
        std::fs::write(module.join("nested/more.txt"), "more\n").unwrap();
        std::fs::write(
            module.join("nested/go.mod"),
            "module example.com/dep/nested\n\ngo 1.24\n",
        )
        .unwrap();
        assert_eq!(base, digest());
        std::fs::remove_file(module.join("nested/go.mod")).unwrap();
        assert_ne!(base, digest());
    }

    #[test]
    #[hardwon(
        "#15530: a provider read opened any recorded name, including paths outside every authority"
    )]
    fn names_that_no_authority_contains_or_the_inventory_lacks_are_refused_unread() {
        let layout = layout();
        let access = layout.access();
        let inventory = layout.inventory();
        let forged = names(std::slice::from_ref(&layout.outside));
        // Not in the inventory: refused whatever the spelling, before any open.
        for read in [
            provider_module_trees_answer,
            provider_standard_directories_answer,
            provider_roots_answer,
        ] {
            assert!(matches!(
                refused(read(&access, &inventory, &forged)),
                ProviderRefusal::Unauthorized { .. }
            ));
        }
        // In an inventory that lists it, a path no authority contains is
        // refused as well: the inventory grants no authority of its own.
        let listing = |kind: &str, directory: &Path, import_path: &str, module: Option<&str>| {
            ProviderInventory::new(vec![GoSelectedProviderPackage {
                kind: kind.into(),
                directory: directory.to_str().unwrap().into(),
                import_path: import_path.into(),
                module_path: module.map(Into::into),
            }])
        };
        let outside_module = listing(
            "module",
            &layout.outside,
            "example.com/out",
            Some("example.com/out"),
        );
        assert!(matches!(
            refused(provider_module_trees_answer(
                &access,
                &outside_module,
                &forged
            )),
            ProviderRefusal::Unauthorized { .. }
        ));
        assert!(matches!(
            refused(provider_roots_answer(&access, &outside_module, &forged)),
            ProviderRefusal::Unauthorized { .. }
        ));
        // A host root itself is not a module root, and a dot-dot name leaves it.
        let dotted = names(&[layout.module().join("../../outside")]);
        let dotted_inventory = listing(
            "module",
            &layout.module().join("../../outside"),
            "example.com/dep",
            Some("example.com/dep"),
        );
        assert!(matches!(
            refused(provider_module_trees_answer(
                &access,
                &dotted_inventory,
                &dotted
            )),
            ProviderRefusal::Unauthorized { .. }
        ));
        // With no host profile there is no GOROOT or GOMODCACHE to authorize.
        let no_host = ProviderAccess::new(Some(&layout.checkout), None);
        assert!(matches!(
            refused(provider_standard_directories_answer(
                &no_host,
                &inventory,
                &names(&[layout.goroot.join("src/fmt")])
            )),
            ProviderRefusal::Unauthorized { .. }
        ));
    }

    #[test]
    #[hardwon(
        "#15530: a local replace spelled under GOMODCACHE or outside the checkout was read as a host or repository root"
    )]
    fn local_path_directives_leaving_the_checkout_are_refused_before_any_read() {
        let layout = layout();
        let access = layout.access();
        std::fs::create_dir_all(layout.checkout.join("submod")).unwrap();
        let directive = |written: &str, base: &Path| GoLocalPathDirective {
            directive: "replace",
            file: PathBuf::from("app/go.mod"),
            written: written.into(),
            target: go_manifest_target(base, written).unwrap(),
        };
        let app = layout.checkout.join("app");
        // checkout/app -> ../submod stays in the checkout; so does a target
        // that does not exist yet.
        for inside in ["../submod", "../missing", "."] {
            access
                .check_local_path_directive(&directive(inside, &app))
                .unwrap_or_else(|error| panic!("{inside}: {error:?}"));
        }
        // The same spelling from the checkout root names a sibling checkout.
        for outside in [
            "../submod",
            "../../../outside",
            layout.outside.to_str().unwrap(),
            // A path a host root contains is still a repository's choice.
            layout.module().to_str().unwrap(),
        ] {
            let base = if outside == "../submod" {
                &layout.checkout
            } else {
                &app
            };
            assert!(
                matches!(
                    access.check_local_path_directive(&directive(outside, base)),
                    Err(ProviderReadError::Refused(
                        ProviderRefusal::OutsideCheckout { .. }
                    ))
                ),
                "{outside}"
            );
        }

        // A link inside the checkout that leaves it is refused, one that stays
        // is not: the target is resolved beneath the checkout's capability.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&layout.outside, layout.checkout.join("link-out")).unwrap();
            symlink("app", layout.checkout.join("link-in")).unwrap();
            assert!(matches!(
                access.check_local_path_directive(&directive("./link-out", &layout.checkout)),
                Err(ProviderReadError::Refused(ProviderRefusal::Escapes { .. }))
            ));
            access
                .check_local_path_directive(&directive("./link-in", &layout.checkout))
                .unwrap();
        }
    }

    /// A workspace member that is a link inside the checkout: the selected
    /// configuration records its manifest under the resolved path, so the
    /// `replace` directives in it are checked as spelled below the `use` and
    /// as resolved through the link.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a go.work use member that is an in-checkout link hid an outside replace in its go.mod"
    )]
    fn a_workspace_member_link_does_not_hide_an_outside_replace() {
        use std::os::unix::fs::symlink;
        let layout = layout();
        let access = layout.access();
        let checkout = &layout.checkout;
        let member = |target: PathBuf, written: &str| GoLocalPathDirective {
            directive: "use",
            file: PathBuf::from("go.work"),
            written: written.into(),
            target,
        };
        let manifest = |replace: &str| {
            format!("module example.com/real\n\ngo 1.23\n\nreplace example.com/ext => {replace}\n")
        };
        std::fs::create_dir_all(checkout.join("sub")).unwrap();
        std::fs::create_dir_all(checkout.join("real")).unwrap();
        symlink("real", checkout.join("alias")).unwrap();
        symlink("../real", checkout.join("sub/alias")).unwrap();
        let outside_replace = |result: Result<(), ProviderReadError>| {
            matches!(
                result,
                Err(ProviderReadError::Refused(
                    ProviderRefusal::OutsideCheckout { .. }
                ))
            )
        };

        // Contained replaces are fine, however the member is spelled.
        std::fs::write(checkout.join("real/go.mod"), manifest("../app")).unwrap();
        for (spelled, written) in [
            (checkout.join("alias"), "./alias"),
            (checkout.join("sub/alias"), "./sub/alias"),
            (checkout.join("real"), "./real"),
        ] {
            access
                .check_local_path_directive(&member(spelled, written))
                .unwrap();
        }
        // `../../outside` leaves the checkout from `alias`, as spelled.
        std::fs::write(checkout.join("real/go.mod"), manifest("../../outside")).unwrap();
        assert!(outside_replace(access.check_local_path_directive(&member(
            checkout.join("alias"),
            "./alias"
        ))));
        // From `sub/alias` it stays in the checkout as spelled and leaves it
        // only as the link resolves (`real`): both spellings are checked.
        assert!(outside_replace(access.check_local_path_directive(&member(
            checkout.join("sub/alias"),
            "./sub/alias"
        ))));
        // A manifest that cannot be parsed is not skipped.
        std::fs::write(checkout.join("real/go.mod"), "not a manifest ((\n").unwrap();
        assert!(matches!(
            access.check_local_path_directive(&member(checkout.join("alias"), "./alias")),
            Err(ProviderReadError::Unavailable(_))
        ));
    }

    /// Capture sees one domain's rows and replay sees every selected domain's.
    /// Two domains that disagree about the module root of one directory leave
    /// no root to authorize it by: replay refuses, and the per-domain capture
    /// that follows decides.
    #[test]
    #[hardwon(
        "#15530: the module root of a directory shared by two domains was whichever row came last"
    )]
    fn rows_that_disagree_about_a_module_root_authorize_nothing() {
        let layout = layout();
        let access = layout.access();
        let directory = layout.module().join("sub");
        let row = |import_path: &str, module: &str| GoSelectedProviderPackage {
            kind: "module".into(),
            directory: directory.to_str().unwrap().into(),
            import_path: import_path.into(),
            module_path: Some(module.into()),
        };
        let group = names(std::slice::from_ref(&directory));
        let under_dep = || row("example.com/dep/sub", "example.com/dep");
        let under_sub = || row("example.com/sub", "example.com/sub");
        // Agreeing rows authorize the directory by its one root.
        let agreed = ProviderInventory::new(vec![under_dep(), under_dep()]);
        provider_module_trees_answer(&access, &agreed, &group).unwrap();
        // Disagreeing rows, in either order, authorize nothing.
        for rows in [
            vec![under_dep(), under_sub()],
            vec![under_sub(), under_dep()],
        ] {
            let conflicted = ProviderInventory::new(rows);
            assert!(matches!(
                refused(provider_module_trees_answer(&access, &conflicted, &group)),
                ProviderRefusal::Unauthorized { .. }
            ));
        }
        // The single-domain inventory of capture still sees its own root.
        provider_module_trees_answer(&access, &ProviderInventory::new(vec![under_sub()]), &group)
            .unwrap();
    }

    /// A group is authorized in full before its first root is opened: an
    /// unauthorized name after a root with a FIFO manifest is refused as
    /// unauthorized, and the FIFO is never reached.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: every provider root was opened and held before the whole group was authorized"
    )]
    fn a_group_is_authorized_before_any_root_is_opened() {
        let layout = layout();
        let access = layout.access();
        std::fs::remove_file(layout.module().join("go.mod")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(layout.module().join("go.mod"))
            .status()
            .unwrap();
        assert!(status.success());
        let package = |directory: &Path, module: &str| GoSelectedProviderPackage {
            kind: "module".into(),
            directory: directory.to_str().unwrap().into(),
            import_path: module.into(),
            module_path: Some(module.into()),
        };
        // The inventory lists the outside directory, so only its authority fails.
        let inventory = ProviderInventory::new(vec![
            package(&layout.module(), "example.com/dep"),
            package(&layout.outside, "example.com/out"),
        ]);
        let mut group = vec![layout.module(), layout.outside.clone()];
        group.sort();
        // The FIFO module sorts first in either order of the pair below.
        for ordered in [group.clone(), group.into_iter().rev().collect::<Vec<_>>()] {
            let group = names(&ordered);
            for result in [
                provider_roots_answer(&access, &inventory, &group),
                provider_module_trees_answer(&access, &inventory, &group),
            ] {
                assert!(
                    matches!(refused(result), ProviderRefusal::Unauthorized { .. }),
                    "{ordered:?}"
                );
            }
        }
        // Alone, the FIFO manifest is what refuses.
        assert!(matches!(
            refused(provider_roots_answer(
                &access,
                &inventory,
                &names(&[layout.module()])
            )),
            ProviderRefusal::NotRegular { .. }
        ));
    }

    /// The module manifest reached through an in-checkout directive is read
    /// beneath the checkout as well, though no package need come from it.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: an unused in-checkout replacement whose go.mod links out of the checkout or is a FIFO was accepted"
    )]
    fn a_manifest_reached_through_a_local_directive_must_stay_in_the_checkout() {
        use std::os::unix::fs::symlink;
        let layout = layout();
        let access = layout.access();
        let submod = layout.checkout.join("submod");
        std::fs::create_dir_all(&submod).unwrap();
        let directive = GoLocalPathDirective {
            directive: "replace",
            file: PathBuf::from("app/go.mod"),
            written: "../submod".into(),
            target: submod.clone(),
        };
        // No go.mod yet: the go command's finding, not a refusal.
        access.check_local_path_directive(&directive).unwrap();
        std::fs::write(submod.join("go.mod"), "module example.com/sub\n").unwrap();
        access.check_local_path_directive(&directive).unwrap();

        std::fs::remove_file(submod.join("go.mod")).unwrap();
        symlink(layout.outside.join("go.mod"), submod.join("go.mod")).unwrap();
        assert!(matches!(
            access.check_local_path_directive(&directive),
            Err(ProviderReadError::Refused(ProviderRefusal::Escapes { .. }))
        ));
        // Even when its target does not exist.
        std::fs::remove_file(submod.join("go.mod")).unwrap();
        symlink(layout.outside.join("missing"), submod.join("go.mod")).unwrap();
        assert!(matches!(
            access.check_local_path_directive(&directive),
            Err(ProviderReadError::Refused(ProviderRefusal::Escapes { .. }))
        ));

        std::fs::remove_file(submod.join("go.mod")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(submod.join("go.mod"))
            .status()
            .unwrap();
        assert!(status.success());
        // A blocking open would wait for a writer that never comes.
        assert!(matches!(
            access.check_local_path_directive(&directive),
            Err(ProviderReadError::Refused(
                ProviderRefusal::NotRegular { .. }
            ))
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#17558: distro GOROOT/src symlinks were refused as escaping GOROOT")]
    fn symlinked_goroot_src_allows_reads_but_refuses_inner_escape() {
        use std::os::unix::fs::symlink;
        let layout = layout();
        let src = layout.goroot.join("src");
        let sibling = layout.goroot.parent().unwrap().join("shared-src");
        std::fs::rename(&src, &sibling).unwrap();
        symlink(&sibling, &src).unwrap();
        let access = layout.access();
        let inventory = layout.inventory();
        let standard = names(&[src.join("fmt")]);
        let roots = names(std::slice::from_ref(&src));
        provider_standard_directories_answer(&access, &inventory, &standard).unwrap();
        provider_roots_answer(&access, &inventory, &roots).unwrap();
        symlink(
            layout.outside.join("outside.go"),
            sibling.join("fmt/escape.go"),
        )
        .unwrap();
        assert!(matches!(
            refused(provider_standard_directories_answer(
                &access, &inventory, &standard
            )),
            ProviderRefusal::Escapes { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a link inside a provider tree, a replace target or a host root read outside the root it was resolved beneath"
    )]
    fn links_that_leave_a_root_are_refused_and_links_inside_it_work() {
        use std::os::unix::fs::symlink;
        let layout = layout();
        let access = layout.access();
        let inventory = layout.inventory();
        let module = names(&[layout.module()]);
        let standard = names(&[layout.goroot.join("src/fmt")]);

        // A link in a downloaded module to another file of the same module is
        // read; one to another module of the cache, or outside it, is not.
        symlink("dep.go", layout.module().join("inside.go")).unwrap();
        symlink(
            layout.module().join("sub/sub.go"),
            layout.module().join("absolute-inside.go"),
        )
        .unwrap();
        provider_module_trees_answer(&access, &inventory, &module).unwrap();
        for target in [
            layout.outside.join("outside.go"),
            layout.gomodcache.join("example.com/other@v1.0.0/x.go"),
        ] {
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, "package x\n").unwrap();
            symlink(&target, layout.module().join("escape.go")).unwrap();
            assert!(
                matches!(
                    refused(provider_module_trees_answer(&access, &inventory, &module)),
                    ProviderRefusal::Escapes { .. }
                ),
                "{target:?}"
            );
            std::fs::remove_file(layout.module().join("escape.go")).unwrap();
        }
        // A directory link is recorded as a link and never entered, and its
        // target is still checked: inside the module it is fine, outside it is
        // refused.
        symlink("sub", layout.module().join("dir-link")).unwrap();
        provider_module_trees_answer(&access, &inventory, &module).unwrap();
        std::fs::remove_file(layout.module().join("dir-link")).unwrap();
        symlink(&layout.outside, layout.module().join("dir-link")).unwrap();
        assert!(matches!(
            refused(provider_module_trees_answer(&access, &inventory, &module)),
            ProviderRefusal::Escapes { .. }
        ));
        std::fs::remove_file(layout.module().join("dir-link")).unwrap();

        // The same for the standard library.
        symlink("print.go", layout.goroot.join("src/fmt/inside.go")).unwrap();
        provider_standard_directories_answer(&access, &inventory, &standard).unwrap();
        symlink(
            layout.outside.join("outside.go"),
            layout.goroot.join("src/fmt/escape.go"),
        )
        .unwrap();
        assert!(matches!(
            refused(provider_standard_directories_answer(
                &access, &inventory, &standard
            )),
            ProviderRefusal::Escapes { .. }
        ));
        std::fs::remove_file(layout.goroot.join("src/fmt/escape.go")).unwrap();

        // go.mod and go.sum are read beneath their module root as well.
        std::fs::remove_file(layout.module().join("go.mod")).unwrap();
        symlink(
            layout.outside.join("go.mod"),
            layout.module().join("go.mod"),
        )
        .unwrap();
        let roots = names(&[layout.module()]);
        assert!(matches!(
            refused(provider_roots_answer(&access, &inventory, &roots)),
            ProviderRefusal::Escapes { .. }
        ));
        std::fs::remove_file(layout.module().join("go.mod")).unwrap();
        std::fs::write(layout.module().join("go.mod"), "module example.com/dep\n").unwrap();
        symlink(
            layout.outside.join("go.sum"),
            layout.module().join("go.sum"),
        )
        .unwrap();
        assert!(matches!(
            refused(provider_roots_answer(&access, &inventory, &roots)),
            ProviderRefusal::Escapes { .. }
        ));
        std::fs::remove_file(layout.module().join("go.sum")).unwrap();

        // A module root that is itself a link is not derived: no host root is
        // reached by a repository-chosen spelling.
        std::fs::rename(layout.module(), layout.gomodcache.join("real")).unwrap();
        symlink(layout.gomodcache.join("real"), layout.module()).unwrap();
        assert!(matches!(
            refused(provider_module_trees_answer(&access, &inventory, &module)),
            ProviderRefusal::Escapes { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a FIFO at go.mod, go.sum or a tree file blocked a provider read or was read as absent"
    )]
    fn a_fifo_in_a_required_input_is_refused_without_blocking() {
        let layout = layout();
        let access = layout.access();
        let inventory = layout.inventory();
        let fifo = |path: &Path| {
            let status = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .unwrap();
            assert!(status.success(), "mkfifo {path:?}");
        };
        let roots = names(&[layout.module()]);
        std::fs::remove_file(layout.module().join("go.mod")).unwrap();
        fifo(&layout.module().join("go.mod"));
        // A blocking open would wait for a writer that never comes.
        assert!(matches!(
            refused(provider_roots_answer(&access, &inventory, &roots)),
            ProviderRefusal::NotRegular { .. }
        ));
        std::fs::remove_file(layout.module().join("go.mod")).unwrap();
        std::fs::write(layout.module().join("go.mod"), "module example.com/dep\n").unwrap();
        fifo(&layout.module().join("go.sum"));
        assert!(matches!(
            refused(provider_roots_answer(&access, &inventory, &roots)),
            ProviderRefusal::NotRegular { .. }
        ));
        std::fs::remove_file(layout.module().join("go.sum")).unwrap();

        // A listed regular file replaced by a FIFO before the read.
        let module = names(&[layout.module()]);
        provider_module_trees_answer(&access, &inventory, &module).unwrap();
        symlink_to_fifo(&layout.module().join("dep.go"), &fifo);
        assert!(matches!(
            refused(provider_module_trees_answer(&access, &inventory, &module)),
            ProviderRefusal::NotRegular { .. }
        ));
    }

    /// A link to a FIFO in place of a regular file: listed as a link, so the
    /// read reaches it, and it names no regular content.
    #[cfg(unix)]
    fn symlink_to_fifo(path: &Path, fifo: &impl Fn(&Path)) {
        let target = path.with_extension("fifo");
        fifo(&target);
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(&target, path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a symlinked host GOROOT or GOMODCACHE, or an absolute link inside one, was refused or read outside the installation"
    )]
    fn symlinked_host_roots_and_absolute_links_inside_them_are_read() {
        use std::os::unix::fs::symlink;
        let layout = layout();
        // The host selects GOROOT and GOMODCACHE through links to the real
        // directories, as an installation prefix or a shared cache does.
        let goroot_link = layout.checkout.parent().unwrap().join("goroot-link");
        let cache_link = layout.checkout.parent().unwrap().join("cache-link");
        symlink(&layout.goroot, &goroot_link).unwrap();
        symlink(&layout.gomodcache, &cache_link).unwrap();
        let access = ProviderAccess::new(
            Some(&layout.checkout),
            Some(&GoHostRoots {
                goroot: goroot_link.clone(),
                gomodcache: cache_link.clone(),
            }),
        );
        let module = cache_link.join("example.com/dep@v1.0.0");
        let package = |kind: &str, directory: PathBuf, import_path: &str, module: Option<&str>| {
            GoSelectedProviderPackage {
                kind: kind.into(),
                directory: directory.to_str().unwrap().into(),
                import_path: import_path.into(),
                module_path: module.map(Into::into),
            }
        };
        let inventory = ProviderInventory::new(vec![
            package(
                "module",
                module.clone(),
                "example.com/dep",
                Some("example.com/dep"),
            ),
            package("standard", goroot_link.join("src/fmt"), "fmt", None),
        ]);
        // Absolute links that name a file inside the installation, spelled
        // through the host link and through the real directory.
        symlink(
            goroot_link.join("src/fmt/print.go"),
            layout.goroot.join("src/fmt/via-host-link.go"),
        )
        .unwrap();
        symlink(
            layout.goroot.join("src/fmt/print.go"),
            layout.goroot.join("src/fmt/via-target.go"),
        )
        .unwrap();
        symlink(
            module.join("dep.go"),
            layout.module().join("via-host-link.go"),
        )
        .unwrap();
        let standard = names(&[goroot_link.join("src/fmt")]);
        let module_names = names(std::slice::from_ref(&module));
        let roots = names(&[goroot_link.join("src"), module.clone()]);
        provider_standard_directories_answer(&access, &inventory, &standard).unwrap();
        provider_module_trees_answer(&access, &inventory, &module_names).unwrap();
        provider_roots_answer(&access, &inventory, &roots).unwrap();

        // An absolute link that leaves the installation is still refused.
        symlink(
            layout.outside.join("outside.go"),
            layout.goroot.join("src/fmt/escape.go"),
        )
        .unwrap();
        assert!(matches!(
            refused(provider_standard_directories_answer(
                &access, &inventory, &standard
            )),
            ProviderRefusal::Escapes { .. }
        ));
        symlink(
            layout.outside.join("outside.go"),
            layout.module().join("escape.go"),
        )
        .unwrap();
        assert!(matches!(
            refused(provider_module_trees_answer(
                &access,
                &inventory,
                &module_names
            )),
            ProviderRefusal::Escapes { .. }
        ));
    }
}
