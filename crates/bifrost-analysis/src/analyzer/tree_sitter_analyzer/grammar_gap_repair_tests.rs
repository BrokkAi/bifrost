//! The deadline a grammar-gap repair runs under.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use brokk_bifrost_test_macros::hardwon;

use super::{
    CancellationToken, LanguageAdapter, ParsedFile, ProjectFile, tree_after_grammar_gap_repair,
};
use crate::analyzer::Language;
use crate::analyzer::store::StoreLanguageAdapter;

/// A language whose grammar-gap repair polls the token it is given, as the Go
/// repair does between parse rounds.
#[derive(Default)]
struct PollingRepair {
    saw_deadline: AtomicBool,
}

impl StoreLanguageAdapter for PollingRepair {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }
    fn language(&self) -> Language {
        Language::Python
    }
}

impl LanguageAdapter for PollingRepair {
    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[],
            interpolations: &[],
            composites: &[],
        }
    }
    fn query_directory(&self) -> &'static str {
        "python"
    }
    fn file_extension(&self) -> &'static str {
        "py"
    }
    fn extract_call_receiver(&self, _reference: &str) -> Option<String> {
        None
    }
    fn parse_file(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
    ) -> ParsedFile {
        unimplemented!()
    }
    fn reparse_grammar_gap(
        &self,
        _source: &str,
        _tree: &tree_sitter::Tree,
        cancellation: Option<&CancellationToken>,
    ) -> Option<tree_sitter::Tree> {
        let token = cancellation.expect("a bounded repair runs under a token");
        let _phase = token.enter_phase("repairing the grammar gap");
        self.saw_deadline.store(
            token.is_cancelled() && token.is_timed_out(),
            Ordering::SeqCst,
        );
        None
    }
}

#[test]
#[hardwon(
    "#14672: a grammar-gap repair's file deadline cancelled the caller's whole request token"
)]
fn a_repair_deadline_stays_local_to_the_file() {
    let adapter = PollingRepair::default();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&adapter.parser_language())
        .expect("Python grammar");
    let tree = parser.parse("pass\n", None).expect("parse");
    let request = CancellationToken::new();
    let _request_phase = request.enter_phase("serving the request");
    // The file's budget is already spent when the repair starts.
    tree_after_grammar_gap_repair(
        &adapter,
        "pass\n",
        tree,
        Some(&request),
        Some(Instant::now()),
    );
    assert!(
        adapter.saw_deadline.load(Ordering::SeqCst),
        "the repair observed its own deadline"
    );
    assert!(
        !request.is_cancelled(),
        "the file's deadline cancelled the request"
    );
    assert!(
        !request.is_timed_out(),
        "the file's deadline timed out the request"
    );
    assert_eq!(
        request.deadline_phase().as_deref(),
        Some("serving the request"),
        "the file's deadline was recorded as the phase a request deadline interrupted"
    );
}
