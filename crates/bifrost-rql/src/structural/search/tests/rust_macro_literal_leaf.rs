//! A proven standard macro whose written operands are all literals is a proven
//! external terminal call site, like any proven std call (#13472, census #22):
//! the refusal is gone, but its external body stays an `ExternalBodyUnavailable`
//! Provider gap. Every other macro invocation keeps its refusal.
use super::*;

const HELPERS: &str = r#"
pub fn dangerous_call() -> bool { true }
pub fn extra() -> u8 { 1 }
pub struct UserDisplay;
impl std::fmt::Display for UserDisplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { dangerous_call(); Ok(()) }
}
"#;

/// The `call-sites-from` and `call-reachability` results from `root` in
/// `source`, both run on one analyzer: each project costs a full ephemeral
/// store build, so a body builds one, not one per query.
struct Probe {
    sites: DetailedCodeQueryResult,
    reach: DetailedCodeQueryResult,
}

fn probe(source: &str) -> Probe {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlibc_print = \"0.1\"\n",
        )
        .file("src/lib.rs", format!("{HELPERS}\n{source}\n"))
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let run = |query: &str| {
        let query = CodeQuery::from_sexp(query).expect("parse query");
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    Probe {
        sites: run(r#"(call-sites-from (enclosing-decl (language rust (function :name "root"))))"#),
        reach: run(&format!(
            r#"(call-reachability :sources (language rust (function :name "root")) :sinks {STD_SINK})"#
        )),
    }
}

const STD_SINK: &str = r#"(filter :where ((target_fq_name regex "^(std|core|alloc)[.]")) (language rust (dispatch-targets (call))))"#;

fn provider_incomplete(result: &DetailedCodeQueryResult) -> Vec<String> {
    result
        .result
        .diagnostics
        .semantic()
        .iter()
        .filter(|diagnostic| {
            diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                && diagnostic.incompleteness
                    == Incompleteness::Operational(DiagnosticExecutionCause::Provider)
        })
        .map(|diagnostic| format!("{:?}: {}", diagnostic.code, diagnostic.message))
        .collect()
}

fn macro_refusals(result: &DetailedCodeQueryResult) -> usize {
    result
        .result
        .diagnostics
        .semantic()
        .iter()
        .filter(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::CallRelationAnalysisFailed
                && diagnostic.message.contains("Rust macro invocation")
        })
        .count()
}

fn site_targets(result: &DetailedCodeQueryResult) -> Vec<Option<String>> {
    result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallSite { value } => Some(value.target_fq_name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn literal_only_standard_macros_are_proven_external_terminal_sites() {
    for (body, target) in [
        (r#"println!("Hello, world!");"#, "std.io.stdio._print"),
        (r#"println!("x",);"#, "std.io.stdio._print"),
        ("println!();", "std.io.stdio._print"),
        (r#"println!("{{}} escaped");"#, "std.io.stdio._print"),
        (r#"eprintln!("oops");"#, "std.io.stdio._eprint"),
        ("eprintln!();", "std.io.stdio._eprint"),
        (r#"print!("x");"#, "std.io.stdio._print"),
        (r#"eprint!("x");"#, "std.io.stdio._eprint"),
        (r#"let _ = format!("plain");"#, "alloc.fmt.format"),
    ] {
        let Probe { sites, reach } = probe(&format!("pub fn root() {{ {body} }}"));
        assert_eq!(
            site_targets(&sites),
            [Some(target.to_string())],
            "{body}: {:#?}",
            sites.result
        );
        assert_eq!(macro_refusals(&sites), 0, "{body}: {:#?}", sites.result);
        assert!(
            reach
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
                        && diagnostic.incompleteness
                            == Incompleteness::Operational(DiagnosticExecutionCause::Provider)
                        && diagnostic
                            .message
                            .contains("call-reachability boundary: external body")
                }),
            "{body}: the external body stays a Provider boundary: {:#?}",
            reach.result.diagnostics
        );
        assert!(
            !reach
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|diagnostic| { diagnostic.message.contains("Rust macro invocation") }),
            "{body}: no macro refusal: {:#?}",
            reach.result.diagnostics
        );
        assert_eq!(
            reach.result.results.len(),
            1,
            "{body}: the root reaches the std terminal: {:#?}",
            reach.result
        );
    }
}

/// Every body keeps its macro refusal on `call-sites-from` and a
/// Provider-class gap on `call-reachability`.
fn assert_refusal_and_provider_gap(bodies: &[&str]) {
    for body in bodies {
        eprintln!("negative case: {body}");
        let Probe { sites, reach } = probe(&format!("pub fn root() {{ {body} }}"));
        assert!(
            macro_refusals(&sites) >= 1,
            "{body}: the refusal stays: {:#?}",
            sites.result.diagnostics
        );
        assert!(
            !provider_incomplete(&reach).is_empty(),
            "{body}: the Provider-class reachability gap stays: {:#?}",
            reach.result.diagnostics
        );
    }
}

// The negative bodies are split across tests so the runner builds their
// projects in parallel.

#[brokk_bifrost_test_macros::hardwon(
    "b5f466b0ae02: malformed standard macro separators lost the Provider refusal"
)]
#[test]
fn macros_with_malformed_operands_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&[
        r#"println!("hello";);"#,
        r#"println!("a"; "b");"#,
        r#"println!("a",, );"#,
        r#"println!("hello" + );"#,
        "assert!(true;);",
    ]);
}

#[test]
fn print_macros_with_non_literal_operands_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&[
        r#"println!("{}", dangerous_call());"#,
        r#"println!("{}", UserDisplay);"#,
        r#"let x = 1; println!("{x}");"#,
        r#"println!("lit", extra());"#,
        r#"println!("{}", 1);"#,
        r#"println!("x", k = 1);"#,
    ]);
}

#[test]
fn other_std_macros_with_non_literal_operands_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&[
        "core::assert!(dangerous_call());",
        r#"core::assert!(dangerous_call(), "msg");"#,
        r#"core::assert!(true, "{}", extra());"#,
        "let x = 1; let y = 1; assert!(x == y);",
        "dbg!(1, dangerous_call());",
        "let _ = vec![dangerous_call()];",
        "let _ = vec![0u8; extra() as usize];",
    ]);
}

#[test]
fn macros_with_non_str_literals_or_non_std_definitions_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&[
        r#"println!(b"bytes");"#,
        r#"println!(c"c string");"#,
        "macro_rules! local { () => { dangerous_call() }; }\n local!();",
        r#"libc_print::libc_println!("x");"#,
    ]);
}

/// Not on the literal-leaf allowlist: the expansion does not always call the
/// layout's runtime member.
#[test]
fn literal_only_macros_off_the_allowlist_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&[
        "core::assert!(true);",
        r#"assert!(true, "m");"#,
        "assert_eq!(1, 2);",
        r#"panic!("x");"#,
        "let _ = vec![];",
        "let _ = vec![1, 2];",
        "dbg!(1);",
    ]);
}

/// The allowlisted macros need their format string (println!() is valid).
#[test]
fn allowlisted_macros_without_their_format_string_keep_the_refusal_and_provider_gap() {
    assert_refusal_and_provider_gap(&["let _ = format!();", "print!();", "eprint!();"]);
}
