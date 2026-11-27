//! A `call_shape` step over the calls of one Python file resolves their
//! callees in one resolver batch, and that batch walks the module's
//! initialization order once, not once per call.

use super::*;
use brokk_bifrost_analysis::analyzer::native_points::{
    native_point_operation_open_count_for_test, reset_native_point_operation_open_count_for_test,
};
use brokk_bifrost_analysis::analyzer::store::python_binding_rows::take_initialization_references_visited_for_test;
use brokk_bifrost_test_macros::hardwon;
use std::fmt::Write as _;

/// A test module in the shape of psf/requests' `tests/test_requests.py`: many
/// small functions, each calling module-level names. Every call that reads a
/// module-level name from inside a function needs the module's initialization
/// order.
fn test_module(procedures: usize) -> String {
    let mut source = String::from("import ftplib\n\nclass Session:\n    pass\n\n");
    for index in 0..procedures {
        writeln!(
            source,
            "def test_{index}(value):\n    session = Session()\n    return ftplib.FTP(str(value), passwd=repr(session))\n"
        )
        .expect("write to a String");
    }
    source
}

/// Run the hard-coded-credentials FTP sink selector over `procedures`
/// functions and return (resolver operations opened, references the
/// initialization walk visited).
fn resolve_every_call(procedures: usize) -> (usize, usize) {
    let source = test_module(procedures);
    let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    // Every call of the file is a row, and the exact callee is filtered
    // afterwards, so the step has to resolve each callee.
    let query = CodeQuery::from_source(
        r#"(limit 1000
          (filter :where ((resolved_external_callee eq "ftplib.FTP"))
            (exact-external-callee (call-shape (language python (call))))))"#,
    )
    .expect("query");

    reset_native_point_operation_open_count_for_test();
    take_initialization_references_visited_for_test();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let opened = native_point_operation_open_count_for_test();
    let visited = take_initialization_references_visited_for_test();

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    assert_eq!(
        result.results.len(),
        procedures,
        "one ftplib.FTP call per procedure: {}",
        result.render_text()
    );
    (opened, visited)
}

#[test]
#[hardwon(
    "#14721: call_shape resolved each Python call in its own operation, and each walked the whole module"
)]
fn python_call_shape_work_follows_the_file_not_calls_times_file() {
    // Four calls per procedure. psf/requests' 1,179-call test file opened one
    // operation per call, and each one walked every reference of the module.
    let (small_opened, small_visited) = resolve_every_call(40);
    let (large_opened, large_visited) = resolve_every_call(80);
    for (procedures, opened) in [(40, small_opened), (80, large_opened)] {
        assert!(
            opened <= 2,
            "{opened} resolver operations for {} calls of one file",
            4 * procedures
        );
    }
    assert!(
        small_visited > 0,
        "the fixture must reach the initialization walk"
    );
    // Twice the module is twice the walk. One walk per call would be four
    // times.
    assert!(
        2 * large_visited <= 5 * small_visited,
        "doubling the file should double the initialization walk: {small_visited} references \
         visited for 40 procedures, {large_visited} for 80"
    );
}
