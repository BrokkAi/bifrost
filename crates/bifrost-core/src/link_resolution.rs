//! Component-by-component resolution within a workspace namespace.
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

/// One entry, without following its final component.
pub enum LinkEntry {
    File,
    Directory,
    Link(String),
    Gitlink,
    Missing,
    Unresolved,
}

/// A namespace whose paths are workspace relative and whose links use `/`.
pub trait LinkNamespace {
    type Error;
    fn entry(&self, path: &str, load_link: bool) -> Result<LinkEntry, Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkResolution {
    File { target: Option<PathBuf> },
    Directory { target: Option<PathBuf> },
    Dangling,
    Unresolved,
}

/// Resolve links and apply parent components to the real directory reached.
pub fn resolve_link<N: LinkNamespace>(
    namespace: &N,
    link_path: &str,
) -> Result<LinkResolution, N::Error> {
    use LinkResolution::{Dangling, Unresolved};
    let mut pending: VecDeque<String> = link_path.split('/').map(str::to_owned).collect();
    // A Git name may contain a host separator or a Windows drive prefix
    // (`C:name`), which a host PathBuf cannot hold as one normal component:
    // joined onto a root it would name a different path. Preserve the kind,
    // but publish a target only when every name is representable on this host.
    let target_path = |components: &[String], last: Option<&str>| {
        let mut target = PathBuf::new();
        for part in components.iter().map(String::as_str).chain(last) {
            if crate::contained_read::validate_component(part.as_ref()).is_err() {
                return None;
            }
            target.push(part);
        }
        Some(target)
    };
    let mut real: Vec<String> = Vec::new();
    let mut hops = 0;
    while let Some(component) = pending.pop_front() {
        match component.as_str() {
            "" | "." => continue,
            ".." => {
                if real.pop().is_none() {
                    return Ok(Unresolved);
                }
                continue;
            }
            _ => {}
        }
        let path = real
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(component.as_str()))
            .collect::<Vec<_>>()
            .join("/");
        match namespace.entry(&path, hops < 40)? {
            LinkEntry::Missing => {
                return Ok(if hops > 0 && !component.contains('\\') {
                    Dangling
                } else {
                    Unresolved
                });
            }
            LinkEntry::Unresolved => return Ok(Unresolved),
            LinkEntry::Link(target) => {
                if hops == 40
                    || target.len() >= 4096
                    || target.is_empty()
                    || target.starts_with('/')
                    || target.contains('\0')
                {
                    return Ok(Unresolved);
                }
                hops += 1;
                for part in target.split('/').rev() {
                    pending.push_front(if part.is_empty() { "." } else { part }.to_owned());
                }
            }
            LinkEntry::Directory => real.push(component),
            LinkEntry::Gitlink => {
                return Ok(if pending.iter().all(|part| part == ".") {
                    LinkResolution::Directory {
                        target: target_path(&real, Some(&component)),
                    }
                } else {
                    Unresolved
                });
            }
            LinkEntry::File => {
                return Ok(if pending.is_empty() {
                    LinkResolution::File {
                        target: target_path(&real, Some(&component)),
                    }
                } else {
                    Unresolved
                });
            }
        }
    }
    Ok(LinkResolution::Directory {
        target: target_path(&real, None),
    })
}

/// Live adapter. Refusals remain unresolved; missing entries are distinguished.
impl LinkNamespace for crate::contained_read::ContainedRoot {
    type Error = std::io::Error;
    fn entry(&self, path: &str, load_link: bool) -> Result<LinkEntry, Self::Error> {
        let path = Path::new(path);
        let metadata = match self.symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LinkEntry::Missing);
            }
            Err(_) => return Ok(LinkEntry::Unresolved),
        };
        if metadata.is_symlink() {
            if !load_link {
                return Ok(LinkEntry::Link(String::new()));
            }
            return Ok(
                match self
                    .read_link(path)
                    .ok()
                    .and_then(|p| p.into_os_string().into_string().ok())
                {
                    Some(target) => LinkEntry::Link(target),
                    None => LinkEntry::Unresolved,
                },
            );
        }
        Ok(if metadata.is_dir() {
            LinkEntry::Directory
        } else if metadata.is_file() {
            LinkEntry::File
        } else {
            LinkEntry::Unresolved
        })
    }
}
