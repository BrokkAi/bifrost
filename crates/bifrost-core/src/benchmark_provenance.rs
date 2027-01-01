//! Shared, framed Git provenance for ignored analyzer benchmarks.

use std::fs;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

/// The bound on each provenance subprocess. A diff of a dirty checkout and
/// the hardware queries finish in seconds; one that does not leaves the
/// provenance field unknown instead of stalling the benchmark.
const PROVENANCE_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PROVENANCE_STDOUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_PROVENANCE_STDERR_BYTES: usize = 1024 * 1024;

pub fn git_tree_fingerprint(root: &Path, excluded_paths: &[&Path]) -> Option<String> {
    let commit = git_commit(root)?;
    let excluded = excluded_paths
        .iter()
        .filter_map(|path| path.strip_prefix(root).ok())
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect::<Vec<_>>();

    let exclusions = excluded
        .iter()
        .map(|relative| format!(":(exclude){relative}"))
        .collect::<Vec<_>>();
    let mut diff_args = vec!["diff", "--binary", "HEAD", "--", "."];
    diff_args.extend(exclusions.iter().map(String::as_str));
    let diff = bounded_output(root, "git", &diff_args, PROVENANCE_COMMAND_TIMEOUT)?;
    let untracked = bounded_output(
        root,
        "git",
        &["ls-files", "--others", "--exclude-standard", "-z"],
        PROVENANCE_COMMAND_TIMEOUT,
    )?;

    let mut hasher = Sha256::new();
    hash_field(&mut hasher, b'c', commit.as_bytes())?;
    hash_field(&mut hasher, b'd', &diff)?;
    for raw_path in untracked.split(|byte| *byte == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let relative = std::str::from_utf8(raw_path).ok()?;
        if excluded.iter().any(|excluded| excluded == relative) {
            continue;
        }
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path).ok()?;
        hash_field(&mut hasher, b'p', raw_path)?;
        if metadata.is_dir() {
            hash_field(&mut hasher, b't', b"directory")?;
            continue;
        }
        hash_field(&mut hasher, b'f', &fs::read(path).ok()?)?;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Some(crate::analyzer::canonical_hash::lower_hex_string(&digest))
}

pub fn git_commit(root: &Path) -> Option<String> {
    command_output_in(root, "git", &["rev-parse", "HEAD"])
}

pub fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    command_output_in(Path::new("."), program, arguments)
}

pub fn command_output_in(root: &Path, program: &str, arguments: &[&str]) -> Option<String> {
    let stdout = bounded_output(root, program, arguments, PROVENANCE_COMMAND_TIMEOUT)?;
    String::from_utf8(stdout)
        .ok()
        .map(|output| output.trim().to_owned())
}

/// The stdout of a successful `program` run in `root`, or `None` when it
/// cannot start, fails, overruns `timeout` or writes more than the output
/// limits. The child inherits this process's environment.
fn bounded_output(
    root: &Path,
    program: &str,
    arguments: &[&str],
    timeout: Duration,
) -> Option<Vec<u8>> {
    let request = crate::process::BoundedProcessRequest {
        program: program.into(),
        args: arguments.iter().map(Into::into).collect(),
        env: Vec::new(),
        clear_env: false,
        cwd: root.to_path_buf(),
        stdin: None,
        timeout,
        stdout_limit: MAX_PROVENANCE_STDOUT_BYTES,
        stderr_limit: MAX_PROVENANCE_STDERR_BYTES,
        description: format!("benchmark provenance command {program} {arguments:?}"),
    };
    crate::process::run_bounded_process(&request, || false)
        .ok()
        .filter(|output| output.status.success())
        .map(|output| output.stdout)
}

fn hash_field(hasher: &mut Sha256, tag: u8, bytes: &[u8]) -> Option<()> {
    hasher.update([tag]);
    hasher.update(u64::try_from(bytes.len()).ok()?.to_le_bytes());
    hasher.update(bytes);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21365: benchmark provenance ran git with no timeout or output cap"
    )]
    fn provenance_commands_are_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let started = std::time::Instant::now();
        let hung = bounded_output(
            root,
            "sh",
            &["-c", "echo partial; exec sleep 30"],
            Duration::from_millis(200),
        );
        assert_eq!(hung, None);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );

        let git = |args: &[&str]| {
            assert!(bounded_output(root, "git", args, PROVENANCE_COMMAND_TIMEOUT).is_some());
        };
        git(&["init", "-q"]);
        std::fs::write(root.join("tracked.rs"), "fn tracked() {}\n").unwrap();
        git(&["add", "tracked.rs"]);
        git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "commit",
            "-qm",
            "m",
        ]);
        let commit = git_commit(root).unwrap();
        assert_eq!(commit.len(), 40, "{commit}");
        let clean = git_tree_fingerprint(root, &[]).unwrap();
        std::fs::write(root.join("untracked.rs"), "fn untracked() {}\n").unwrap();
        assert_ne!(git_tree_fingerprint(root, &[]).unwrap(), clean);
    }

    #[test]
    fn field_framing_distinguishes_path_content_boundaries() {
        fn digest(fields: &[(u8, &[u8])]) -> String {
            let mut hasher = Sha256::new();
            for &(tag, bytes) in fields {
                hash_field(&mut hasher, tag, bytes).unwrap();
            }
            let digest: [u8; 32] = hasher.finalize().into();
            crate::analyzer::canonical_hash::lower_hex_string(&digest)
        }

        assert_ne!(
            digest(&[(b'p', b"a"), (b'f', b"bc")]),
            digest(&[(b'p', b"ab"), (b'f', b"c")])
        );
    }
}
