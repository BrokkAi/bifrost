//! Linker aliases bypass import visibility and ordinary reference spelling.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::go_facts::GoLinkname;

// Include build-excluded and test files on both sides. A rename must not
// break a directive in another build. The directory conservatively covers
// every package instance containing a local declaration, including overlays.
pub(crate) const TARGET_SQL: &str = "
SELECT l.target FROM main.source_go_linknames l
CROSS JOIN temp.selected_resolution_mounts m ON m.blob_id=l.blob_id
WHERE l.target_name IN (?1, '') AND m.storage_language='go' LIMIT 65537";

pub(crate) const LOCAL_SQL: &str = "
SELECT m.persisted_relative_path FROM main.source_go_linknames l
CROSS JOIN temp.selected_resolution_mounts m ON m.blob_id=l.blob_id
WHERE l.local_name=?1 AND m.storage_language='go'";

selected_queries! {
    selection GoLinknameTargets {
        params: String, answer: Vec<String>, sql: TARGET_SQL,
        read: |st: &mut rusqlite::Statement<'_>, name: &String| Ok(st.query_map([name], |r| r.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<String>| rows.iter().map(|s| s.len()+24).sum(),
        params_bytes: |name: &String| name.len()+24,
        contract: |_: &String, _: &Vec<String>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoLinknameLocals {
        params: String, answer: Vec<String>, sql: LOCAL_SQL,
        read: |st: &mut rusqlite::Statement<'_>, name: &String| Ok(st.query_map([name], |r| r.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<String>| rows.iter().map(|s| s.len()+24).sum(),
        params_bytes: |name: &String| name.len()+24,
        contract: |_: &String, _: &Vec<String>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
}

// Go cmd/internal/objabi.PathToPrefix escapes bytes, including dots only
// in the final path component.
fn escaped_prefix(path: &str) -> String {
    use std::fmt::Write;
    let last = path.rfind('/').map_or(0, |slash| slash + 1);
    let mut escaped = String::with_capacity(path.len());
    for (i, b) in path.bytes().enumerate() {
        if b <= b' ' || b >= 127 || matches!(b, b'%' | b'"') || (i >= last && b == b'.') {
            write!(escaped, "%{b:02x}").unwrap();
        } else {
            escaped.push(char::from(b));
        }
    }
    escaped
}

/// A simple qualifier identifies a package for a top-level declaration
/// or receiver type. A promoted method can have a wrapper in another package
/// (q.(*Outer).Run), possibly qualified by its declaring path. Keep every
/// unfamiliar symbol position open, including compiler-generated suffixes.
pub(crate) fn reaches(before: &str, path: &str, package: &str, method: bool) -> bool {
    let Some(qualifier) = before
        .strip_suffix('.')
        .or_else(|| before.strip_suffix(".(*"))
    else {
        return true;
    };
    if !GoLinkname::is_pure_import_path(qualifier)
        || qualifier
            .rsplit('/')
            .next()
            .is_some_and(|tail| tail.contains('.'))
    {
        return true;
    }
    let path = brokk_bifrost_store_api::go_package_context::go_base_import_path(path);
    let escaped = escaped_prefix(path);
    [path, escaped.as_str()]
        .into_iter()
        .chain((package == "main").then_some("main"))
        .any(|prefix| {
            if method {
                qualifier
                    .strip_suffix(prefix)
                    .is_some_and(|rest| rest.ends_with('.'))
            } else {
                qualifier == prefix
            }
        })
}
