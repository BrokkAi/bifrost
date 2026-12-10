//! SecBench.js scorer (#17159).
//!
//! SecBench.js (<https://github.com/cristianstaicu/SecBench.js>) is a set of
//! 600 real vulnerabilities in npm packages, each with an executable exploit.
//! A case is `<class>/<package>_<version>/package.json`: the vulnerable
//! version, the advisory links, the fixed version when one is known, and the
//! `sink`, the `file:line:col` inside the package where a Node.js built-in
//! receives the exploit's payload. Upstream found the sinks by running the
//! exploits under instrumentation, so the ground truth is a sink observed to
//! fire, not an advisory's guess.
//!
//! OWASP publishes its Benchmark for Java and Python only. SecBench.js is
//! the JavaScript suite with located ground truth, and it complements the
//! OpenSSF CVE Benchmark (`crate::ossf_cve_benchmark`): a larger case set,
//! confirmed by exploits rather than by advisory metadata.
//!
//! The cases are read into the OpenSSF harness's case model and scored by its
//! rule and its live runner: the vulnerable version stands for the pre-patch
//! commit, the fixed version for the post-patch commit, and the sink for the
//! weakness location. A case without a fixed version is scored on detection
//! alone. The policies are the same Node.js call-sink tables, rendered under
//! this suite's name; every function parameter is a source, which is how a
//! library's attacker input arrives.
//!
//! Only command injection, path traversal and code injection are scored.
//! Prototype pollution and ReDoS have no taint category: their cases are read,
//! counted and reported out of scope.
//!
//! Running it: the fetch script (`.agents/scripts/secbench-js-fetch.py`)
//! downloads the npm tarball of each scored case's vulnerable and fixed
//! version into `<trees>/<class>/<case>/{pre,post}` without installing or
//! running anything. `secbench-js` analyzes the trees and appends one record
//! per case; `secbench-js-score` scores the records and prints the suite's
//! vetting census.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ossf_cve_benchmark::{CveCase, NODE_CALL_SINK_CATEGORIES, Site, category_for_cwe};
use crate::owasp_benchmark::{BenchmarkSuite, PolicyNaming, Source};

/// The upstream commit the case metadata is read from.
pub const UPSTREAM_COMMIT: &str = "5d362353550a8baa42bba34edd26e5fb86d41b60";

/// [`crate::ossf_cve_benchmark::cases_sha256`] of every case at
/// [`UPSTREAM_COMMIT`]. A score names the upstream commit only when the cases
/// it read hash to this.
pub const UPSTREAM_CASES_SHA256: &str =
    "fe486f5275b572a0c250e79159daf736a6ed12cbf863d78390b9101336ba6801";

/// Every class directory, with the CWE its cases are about. The CWE decides
/// the taint category through [`category_for_cwe`]; prototype pollution
/// (CWE-1321) and ReDoS (CWE-1333) map to none.
const CLASSES: &[(&str, &str)] = &[
    ("code-injection", "CWE-94"),
    ("command-injection", "CWE-78"),
    ("path-traversal", "CWE-22"),
    ("prototype-pollution", "CWE-1321"),
    ("redos", "CWE-1333"),
];

/// SecBench.js, as the shared policy renderer reads it. The source and sink
/// tables are the OpenSSF CVE Benchmark's: both suites are Node.js
/// libraries whose attacker input is an exported function's argument.
pub static SECBENCH_JS: BenchmarkSuite = BenchmarkSuite {
    name: "SecBench.js",
    repo: "https://github.com/cristianstaicu/SecBench.js",
    version: UPSTREAM_COMMIT,
    expected_results_file: "package.json",
    policy_naming: PolicyNaming {
        id_prefix: "bifrost.secbench-js",
        title: "SecBench.js",
        taxonomy: "SecBench.js",
    },
    languages: &["javascript", "typescript"],
    sources: &[Source::Parameter],
    // Every function parameter is a source, so the source table leaves
    // nothing out.
    source_gaps: &[],
    // Every parameter is a source, so a function is rooted through its own
    // parameters and needs no authored entry.
    entry_points: &[],
    categories: NODE_CALL_SINK_CATEGORIES,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseFile {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    sink: Option<String>,
}

/// The version part of a case directory, `<package>_<version>`.
fn case_version(case_dir: &str) -> Result<&str, String> {
    case_dir
        .rsplit_once('_')
        .map(|(_, version)| version)
        .ok_or_else(|| format!("case directory {case_dir:?} is not <package>_<version>"))
}

/// The case's fixed version, or `None`. Some entries write `=1.2.3` or
/// `= 1.2.3`, and some name the vulnerable version itself, which is no fix.
/// The fetch script applies the same reading.
fn fixed_version(recorded: Option<&str>, vulnerable: &str) -> Option<String> {
    let fixed = recorded?.trim_start_matches('=').trim();
    (!fixed.is_empty() && fixed != "n/a" && fixed != vulnerable).then(|| fixed.to_owned())
}

/// A `file:line:col` sink as a weakness site. The file may hold a colon, so
/// the line and column are taken from the right.
fn sink_site(sink: &str) -> Result<Site, String> {
    let mut parts = sink.rsplitn(3, ':');
    let (Some(_column), Some(line), Some(file)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("sink {sink:?} is not file:line:col"));
    };
    let line = line
        .parse()
        .map_err(|error| format!("sink {sink:?} line: {error}"))?;
    Ok(Site {
        file: file.to_owned(),
        line,
    })
}

/// Parse one case's `package.json`. `class` and `case_dir` name it, and
/// `cwe` is its class's CWE.
pub fn parse_case(class: &str, cwe: &str, case_dir: &str, json: &str) -> Result<CveCase, String> {
    use sha2::{Digest, Sha256};

    let file: CaseFile = serde_json::from_str(json).map_err(|error| error.to_string())?;
    let version = case_version(case_dir)?;
    let weaknesses = match file.sink.as_deref().map(str::trim) {
        None | Some("" | "n/a") => Vec::new(),
        Some(sink) => vec![sink_site(sink)?],
    };
    let mut cwes = vec![cwe.to_owned()];
    cwes.extend(file.id.filter(|id| !id.is_empty()));
    Ok(CveCase {
        cve: format!("{class}/{case_dir}"),
        repository: case_dir.to_owned(),
        pre_commit: version.to_owned(),
        post_commit: fixed_version(file.fixed_version.as_deref(), version),
        weaknesses,
        categories: category_for_cwe(cwe).into_iter().collect(),
        cwes,
        metadata_sha256: brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &Sha256::digest(json.as_bytes()).into(),
        ),
    })
}

/// Read every case under the checkout's class directories, in case order.
pub fn load_cases(benchmark_root: &Path) -> Result<Vec<CveCase>, String> {
    let mut cases = Vec::new();
    for (class, cwe) in CLASSES {
        let dir = benchmark_root.join(class);
        let mut case_dirs: Vec<String> = fs::read_dir(&dir)
            .map_err(|error| format!("read {}: {error}", dir.display()))?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()
            .map_err(|error| format!("list {}: {error}", dir.display()))?;
        case_dirs.sort();
        for case_dir in case_dirs {
            let path = dir.join(&case_dir).join(SECBENCH_JS.expected_results_file);
            if !path.is_file() {
                continue;
            }
            let json = fs::read_to_string(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            cases.push(
                parse_case(class, cwe, &case_dir, &json)
                    .map_err(|error| format!("parse {}: {error}", path.display()))?,
            );
        }
    }
    Ok(cases)
}

/// The suite's shape per class, before any run: how many cases a score can
/// rest on. Every case is vulnerable, so detection is the only rate the
/// vulnerable versions give; precision comes only from the cases with both a
/// sink and a fixed version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClassCensus {
    pub cases: usize,
    pub scored: bool,
    pub with_sink: usize,
    pub with_fixed_version: usize,
    pub with_sink_and_fixed_version: usize,
}

/// Count each class's cases, sinks and fixed versions.
pub fn census(cases: &[CveCase]) -> BTreeMap<String, ClassCensus> {
    let mut by_class: BTreeMap<String, ClassCensus> = BTreeMap::new();
    for case in cases {
        let class = case
            .cve
            .split_once('/')
            .map_or(case.cve.as_str(), |(class, _)| class);
        let row = by_class.entry(class.to_owned()).or_default();
        row.cases += 1;
        row.scored = !case.categories.is_empty();
        let sink = !case.weaknesses.is_empty();
        let fixed = case.post_commit.is_some();
        row.with_sink += usize::from(sink);
        row.with_fixed_version += usize::from(fixed);
        row.with_sink_and_fixed_version += usize::from(sink && fixed);
    }
    by_class
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ossf_cve_benchmark::{
        CaseRecord, CaseStatus, PatchVerdict, RuleAlerts, Verdict, verdict,
    };
    use crate::owasp_benchmark::InjectionCategory;

    /// Upstream's case shape, with the irregular fixed versions it holds:
    /// `n/a`, a leading `=`, and the vulnerable version named as its own fix.
    #[test]
    fn parses_upstream_cases_and_normalizes_fixed_versions() {
        let curling = parse_case(
            "command-injection",
            "CWE-78",
            "curling_0.2.0",
            r#"{"id": "CVE-2019-10789", "dependencies": {"curling": "0.2.0"},
                "links": {"source1": "https://security.snyk.io/vuln/SNYK-JS-CURLING-546484"},
                "fixedVersion": "1.1.0", "fixCommit": "n/a",
                "sink": "lib/curl-transport.js:56:3"}"#,
        )
        .expect("the upstream shape parses");
        assert_eq!(curling.cve, "command-injection/curling_0.2.0");
        assert_eq!(curling.pre_commit, "0.2.0");
        assert_eq!(curling.post_commit.as_deref(), Some("1.1.0"));
        assert_eq!(
            curling.weaknesses,
            vec![Site {
                file: "lib/curl-transport.js".to_owned(),
                line: 56
            }]
        );
        assert_eq!(curling.categories, vec![InjectionCategory::Cmdi]);

        for (recorded, expected) in [
            ("n/a", None),
            ("=1.20.0", None),
            ("= 2.0.0", Some("2.0.0")),
            ("1.20.0", None),
        ] {
            assert_eq!(
                fixed_version(Some(recorded), "1.20.0").as_deref(),
                expected,
                "{recorded:?}"
            );
        }

        let pollution = parse_case(
            "prototype-pollution",
            "CWE-1321",
            "101_1.0.0",
            r#"{"id": "", "fixedVersion": "n/a", "sink": "n/a"}"#,
        )
        .expect("a case without a sink parses");
        assert!(pollution.categories.is_empty());
        assert!(pollution.weaknesses.is_empty());
        assert_eq!(pollution.cwes, vec!["CWE-1321".to_owned()]);
    }

    /// A case without a fixed version, or whose fixed tree is missing, is
    /// scored on detection alone, and a case without a sink has no target to
    /// be scored against.
    #[test]
    fn detection_without_a_fix_and_cases_without_a_sink() {
        let mut case = parse_case(
            "path-traversal",
            "CWE-22",
            "11xiaoli_1.1.0",
            r#"{"fixedVersion": "n/a", "sink": "dome.js:5:8"}"#,
        )
        .expect("parses");
        let record = |status, pre: Vec<Site>| CaseRecord {
            cve: case.cve.clone(),
            identity: None,
            metadata_sha256: None,
            status,
            detail: None,
            rules: vec![RuleAlerts {
                rule: "pathtraver".to_owned(),
                pre,
                pre_sink_endpoints: 1,
                ..RuleAlerts::default()
            }],
            weakness_roots: None,
            seconds: 0.0,
            post_unavailable: false,
        };
        let on_target = record(CaseStatus::Analyzed, case.weaknesses.clone());
        assert_eq!(
            verdict(&case, &on_target),
            Verdict::Detected(PatchVerdict::NoPatchedVersion)
        );
        // A recorded fix whose tree could not be fetched leaves the
        // detection standing and the patch unjudged, even though the empty
        // post-patch alert list looks like a drop.
        case.post_commit = Some("1.2.0".to_owned());
        let mut fix_unfetched = on_target.clone();
        fix_unfetched.post_unavailable = true;
        assert_eq!(
            verdict(&case, &fix_unfetched),
            Verdict::Detected(PatchVerdict::PatchedVersionUnavailable)
        );
        case.weaknesses.clear();
        assert_eq!(
            verdict(&case, &record(CaseStatus::NoGroundTruth, Vec::new())),
            Verdict::NoGroundTruth
        );
        // Another tool's analyzed record of a case without a location
        // scores the same way, not as a miss.
        assert_eq!(
            verdict(&case, &record(CaseStatus::Analyzed, Vec::new())),
            Verdict::NoGroundTruth
        );
        let rows = census(&[case]);
        assert_eq!(rows["path-traversal"].cases, 1);
        assert_eq!(rows["path-traversal"].with_sink, 0);
    }
}
