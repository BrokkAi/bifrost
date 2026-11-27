use crate::analyzer::rust::native_points::*;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::project::OverlayProject;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::DeclarationKind;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::Range;

use crate::analyzer::RustAnalyzer;
use crate::analyzer::rust::test_support::inline_source_project;
use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverBudgetLimit,
};
use brokk_bifrost_test_macros::hardwon;
use std::path::Path;
use std::sync::Arc;

#[test]
#[hardwon("#14961: staged macros reopened the whole Rust inventory to read each caller's coverage")]
fn dispatch_topology_coverage_retains_its_receipt_after_macro_staging() {
    use crate::analyzer::rust::RustDispatchTopologyCoverage;
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionStageOutcome;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::take_selection_read_count_for_test;
    use brokk_bifrost_analysis::analyzer::{ReadKey, read_ledger::LookupKind};

    let mut fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"stage_coverage\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", "mod first; mod second; mod third;\n");
    let callers = ["src/first.rs", "src/second.rs", "src/third.rs"];
    for (index, caller) in callers.iter().enumerate() {
        fixture = fixture.file(
            *caller,
            format!(
                "macro_rules! identity {{ ($value:expr) => {{ $value }}; }}\n\
                 pub fn target() {{}}\npub fn caller() {{ identity!({index}); target(); }}\n"
            ),
        );
    }
    let project = fixture.build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer).unwrap();
    let cancellation = CancellationToken::new();
    let _query = AnalyzerQueryScope::new(analyzer);
    let factory = RustDefinitionOperationFactory::new(analyzer, &cancellation).unwrap();
    let SelectedResolutionOperationOpenOutcome::Ready(operation) =
        factory.open(&cancellation).unwrap()
    else {
        panic!("fixture opens");
    };
    take_selection_read_count_for_test();

    for caller in callers {
        let file = project.file(caller);
        let before_stage = operation.ready.inventory.staged_read_epoch();
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(&[file.rel_path()], &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        assert_ne!(operation.ready.inventory.staged_read_epoch(), before_stage);
        assert_eq!(
            take_selection_read_count_for_test(),
            0,
            "{caller}: macro stage"
        );
        let _frame = factory.operation_read_frame(&operation).unwrap();
        let (result, reads) = capture_query_reads(analyzer, || {
            rust.selected_dispatch_topology_coverage(&file, &cancellation)
        });
        let coverage = result.expect("coverage on the dispatch inventory");
        assert!(matches!(coverage, RustDispatchTopologyCoverage::Complete));
        assert_eq!(reads.persistence_refusals(), 0, "{:?}", reads.keys());
        assert!(
            reads.keys().iter().any(|key| {
                matches!(key, ReadKey::Lookup { kind: LookupKind::Derivation(kind), .. }
                    if kind.0 == "derivation:rust_file_topology_coverage:v1")
            }),
            "{:?}",
            reads.keys()
        );
        assert_eq!(
            take_selection_read_count_for_test(),
            0,
            "{caller}: coverage read"
        );
    }
}

#[test]
#[hardwon("#14961: a withdrawn Rust topology could mix live owners with stale selected placements")]
fn dispatch_topology_coverage_rejects_same_revision_withdrawal() {
    use crate::analyzer::rust::RustDispatchTopologyCoverage;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::{
        IncompleteReason, UnavailableCause,
    };

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"mixed_coverage\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", "pub fn caller() {}\n")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer).unwrap();
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::new();
    let _query = AnalyzerQueryScope::new(analyzer);
    let factory = RustDefinitionOperationFactory::new(analyzer, &cancellation).unwrap();
    let SelectedResolutionOperationOpenOutcome::Ready(operation) =
        factory.open(&cancellation).unwrap()
    else {
        panic!("fixture opens");
    };
    let read = || {
        let _frame = factory.operation_read_frame(&operation).unwrap();
        rust.selected_dispatch_topology_coverage(&file, &cancellation)
    };
    assert!(matches!(read(), Ok(RustDispatchTopologyCoverage::Complete)));

    // The crate publication and its unit summaries are replaced in separate
    // transactions. Simulate the gap, while keeping this operation's TEMP rows.
    workspace.store().unwrap().execute_selection_publication(|conn| {
        let _fixture = Fixture::new(conn);
        assert_eq!(conn.execute(
            "DELETE FROM rust_crate_versions WHERE valid_until IS NULL
             AND topology_id IN (SELECT topology_id FROM rust_crate_topologies WHERE crate_name='mixed_coverage')",
            []
        ).unwrap(), 1);
    });
    assert!(matches!(
        read(),
        Err(UnavailableCause::Incomplete(
            IncompleteReason::InventoryStale
        ))
    ));
}

#[test]
#[hardwon("#5231: prefetched calls changed operation ordinals in public binding diagnostics")]
fn incomplete_binding_diagnostics_do_not_depend_on_operation_ordinals() {
    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason as Reason;

    let render = |left, right, unknown, context| {
        let left = SemanticId::operation_local(left);
        let right = SemanticId::operation_local(right);
        let names = BTreeMap::from([(left, "left".to_owned()), (right, "right".to_owned())]);
        let completion = ResolutionCompletion::incomplete([
            Reason::UnsupportedSemantic(SemanticId::local(1, 181)),
            Reason::UnsupportedSemantic(left),
            Reason::UnsupportedSemantic(right),
            Reason::ReceiverBudgetExhausted(SemanticId::operation_local(unknown)),
            Reason::UnsupportedSemantic(SemanticId::context_local(context)),
        ]);
        describe_incomplete_binding(&completion, &names, &BTreeMap::new())
    };

    // Earlier demands change both the ordinals and their relative ordering.
    let before = render(202, 209, 300, 5);
    let after = render(46, 41, 100, 900);
    assert_eq!(before, after);
    assert_eq!(
        after,
        concat!(
            "receiver_budget_exhausted(runtime semantic), ",
            "unsupported_semantic(runtime semantic), ",
            "unsupported_semantic(runtime semantic, left), ",
            "unsupported_semantic(runtime semantic, right), ",
            "unsupported_semantic(semantic)"
        )
    );
}

#[track_caller]
fn rust_source_project(source: &str) -> (BuiltInlineTestProject, RustAnalyzer) {
    inline_source_project("native_points", source)
}

fn rust_tree(source: &str) -> tree_sitter::Tree {
    brokk_bifrost_analysis::test_support::parse_fixture_tree(
        source,
        tree_sitter_rust::LANGUAGE.into(),
    )
}

#[track_caller]
fn reference_site_from_range(
    source: &str,
    start_byte: usize,
    end_byte: usize,
) -> ResolvedReferenceSite {
    brokk_bifrost_analysis::test_support::resolved_reference_site_from_range(
        "src/lib.rs",
        source,
        start_byte,
        end_byte,
    )
}

#[track_caller]
fn reference_site(source: &str, spelling: &str) -> ResolvedReferenceSite {
    let start_byte = source
        .rfind(spelling)
        .unwrap_or_else(|| panic!("{spelling:?} reference is absent from fixture"));
    reference_site_from_range(source, start_byte, start_byte + spelling.len())
}

fn rust_2018_macro_reexport_project() -> (BuiltInlineTestProject, &'static str) {
    let other = "pub fn a() -> u32 { crate::macros::m!() }\n\
use crate::macros::m;\n\
pub fn b() -> u32 { m!() }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"macro_reexport\"\nversion = \"0.1.0\"\nedition = \"2018\"\n",
        )
        .file("src/lib.rs", "mod macros;\nmod other;\n")
        .file(
            "src/macros.rs",
            "macro_rules! m { () => { 1u32 }; }\npub(crate) use m;\n",
        )
        .file("src/other.rs", other)
        .build();
    (fixture, other)
}

fn rust_2018_reexport_site(source: &str, start: usize) -> ResolvedReferenceSite {
    let start_line = source[..start]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count();
    brokk_bifrost_analysis::test_support::resolved_reference_site(
        "src/other.rs".to_owned(),
        "m".to_owned(),
        Range {
            start_byte: start,
            end_byte: start + 1,
            start_line,
            end_line: start_line,
        },
    )
}

fn run_definition(
    source: &str,
    spelling: &str,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let site = reference_site(source, spelling);
    run_definition_at_site(source, &site, budget, cancellation)
}

fn run_definition_at_site(
    source: &str,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let (fixture, analyzer) = rust_source_project(source);
    let file = fixture.file("src/lib.rs");
    let tree = rust_tree(source);
    resolve_rust_definition_bounded(crate::analyzer::rust::test_support::bounded_receiver_query(
        &analyzer,
        &file,
        source,
        Some(&tree),
        site,
        budget,
        cancellation,
    ))
}

fn run_type(
    source: &str,
    spelling: &str,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<TypeLookupOutcome> {
    let (fixture, analyzer) = rust_source_project(source);
    let file = fixture.file("src/lib.rs");
    let site = reference_site(source, spelling);
    let tree = rust_tree(source);
    resolve_rust_type_bounded(crate::analyzer::rust::test_support::bounded_receiver_query(
        &analyzer,
        &file,
        source,
        Some(&tree),
        &site,
        budget,
        cancellation,
    ))
}

fn complete_definition(
    result: BoundedResolution<DefinitionLookupOutcome>,
) -> DefinitionLookupOutcome {
    complete_native_result(result, "definition")
}

fn complete_type(result: BoundedResolution<TypeLookupOutcome>) -> TypeLookupOutcome {
    complete_native_result(result, "type")
}

fn complete_native_result<T>(result: BoundedResolution<T>, kind: &str) -> T {
    match result {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Exceeded { limit, .. } => {
            panic!("expected complete native {kind}, exceeded {limit:?}")
        }
        BoundedResolution::Unavailable { reason, .. } => {
            panic!("expected complete native {kind}, unavailable: {reason}")
        }
        BoundedResolution::Cancelled { .. } => panic!("expected complete native {kind}"),
    }
}

#[test]
fn native_self_member_excludes_unrelated_open_owner() {
    let source = r#"
mod first {
    struct Context;
    impl Context {
        fn edge(&self) {}
        fn caller(&self) { self.edge(); }
    }
}
mod second {
    unknown_items!();
    struct OtherContext;
    impl OtherContext {
        fn edge(&self) {}
    }
}
"#;
    for (source, expected) in [
        (source.to_owned(), DefinitionLookupStatus::Resolved),
        (
            source.replacen("mod first {", "mod first { unknown_items!();", 1),
            DefinitionLookupStatus::Incomplete,
        ),
    ] {
        let start = source.find("self.edge").unwrap() + "self.".len();
        let site = reference_site_from_range(&source, start, start + "edge".len());
        let outcome = complete_definition(run_definition_at_site(
            &source,
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ));
        assert_eq!(outcome.status, expected, "{source}\n{outcome:#?}");
        assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
        assert!(
            outcome.definitions[0]
                .fq_name()
                .contains("first.Context.edge")
        );
    }
}

#[test]
#[hardwon("77a06ad02155: function-local imports lost their lexical scope in native resolution")]
fn native_function_local_import_keeps_its_lexical_scope() {
    let source = "pub mod model { pub struct Item; } fn local() { use crate::model as alias; let _: alias::Item; } fn outside() { let _: alias::Item; }";
    let local = source.find("alias::Item").unwrap();
    let site = reference_site_from_range(source, local, local + 5);
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1);
    let outside = source.rfind("alias::Item").unwrap();
    let site = reference_site_from_range(source, outside, outside + 5);
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert!(outcome.definitions.is_empty(), "{outcome:#?}");
}

/// rustc resolves a single-segment macro name in textual scope first, so a
/// visible `macro_rules!` wins over every import of the scope. A glob from the
/// unindexed std is open in every namespace, and it must not reopen the
/// textual answer.
#[test]
#[hardwon("#3746: a macro_rules binder lost precedence to a same-scope import")]
fn native_textual_macro_is_not_reopened_by_an_unindexed_glob() {
    let source = "macro_rules! textual_macro { () => {} }\nuse std::sync::atomic::Ordering::*;\npub fn caller() {\n    textual_macro!();\n}\n";
    let outcome = complete_definition(run_definition(
        source,
        "textual_macro",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    assert_eq!(
        outcome.definitions[0].short_name(),
        "textual_macro",
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#4925: macro head binding ignored textual scope without an expansion frontier")]
fn native_macro_heads_follow_textual_scope_and_import_authority() {
    let lib = "mod before;\n\
macro_rules! shadowed { () => { 1 }; }\n\
fn between() { shadowed!(); }\n\
macro_rules! shadowed { () => { 2 }; }\n\
mod after;\n\
mod inline { pub fn use_parent() { shadowed!(); } }\n\
#[macro_export]\nmacro_rules! exported { () => {}; }\n\
#[macro_use]\nmod imported;\n\
pub mod local_shadow {\n\
    use crate::exported as selected;\n\
    macro_rules! selected { () => {}; }\n\
    pub fn call() { selected!(); imported!(); }\n\
}\n\
pub mod external { pub fn call() { exported!(); } }\n";
    let lib = format!("{lib}\npub fn use_imported() {{ imported!(); }}\n");
    let before = "pub fn call() { shadowed!(); }\n";
    let after = "pub fn call() { shadowed!(); }\n";
    let imported = "pub fn call() { imported!(); }\nmacro_rules! imported { () => {}; }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"macro_scope\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", &lib)
        .file("src/before.rs", before)
        .file("src/after.rs", after)
        .file("src/imported.rs", imported)
        .build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());

    let answer = |path: &str, source: &str, spelling: &str| {
        let start = source
            .rfind(spelling)
            .unwrap_or_else(|| panic!("{spelling:?} is absent in {path}"));
        let site = reference_site_from_range(source, start, start + spelling.len());
        resolve_point_answers(&analyzer, &fixture.file(path), &site)
            .into_iter()
            .next()
            .expect("macro reference has one selected answer")
    };
    let before_answer = answer("src/before.rs", before, "shadowed");
    assert!(
        before_answer.definitions.is_empty(),
        "{:?}",
        before_answer.definitions
    );
    assert_eq!(
        before_answer.resolution.completion(),
        &ResolutionCompletion::Complete
    );
    let between_start = lib.find("fn between() { ").unwrap() + "fn between() { ".len();
    let between_site = reference_site_from_range(&lib, between_start, between_start + 8);
    let between_answer =
        resolve_point_answers(&analyzer, &fixture.file("src/lib.rs"), &between_site)
            .into_iter()
            .next()
            .expect("between macro reference has one selected answer");
    let after_answer = answer("src/after.rs", after, "shadowed");
    let inline_source_start = lib.find("mod inline").unwrap();
    let inline_source = &lib[inline_source_start..];
    let inline_start = inline_source.find("shadowed!").unwrap();
    let inline_site = reference_site_from_range(
        &lib,
        lib.find("mod inline").unwrap() + inline_start,
        lib.find("mod inline").unwrap() + inline_start + "shadowed".len(),
    );
    let inline_answer = resolve_point_answers(&analyzer, &fixture.file("src/lib.rs"), &inline_site)
        .into_iter()
        .next()
        .expect("inline macro reference has one selected answer");
    assert_eq!(between_answer.resolution.binding().targets().len(), 1);
    assert_eq!(after_answer.resolution.binding().targets().len(), 1);
    assert_eq!(inline_answer.resolution.binding().targets().len(), 1);
    assert_ne!(
        between_answer.resolution.binding().targets(),
        after_answer.resolution.binding().targets(),
        "later textual definition has a distinct canonical site"
    );
    assert_eq!(
        after_answer.resolution.binding().targets(),
        inline_answer.resolution.binding().targets(),
        "inline module inherits the latest visible textual macro"
    );

    let imported_answer = answer("src/lib.rs", &lib, "imported");
    assert_eq!(imported_answer.resolution.binding().targets().len(), 1);
    let exported_answer = answer("src/lib.rs", &lib, "exported");
    assert_eq!(exported_answer.resolution.binding().targets().len(), 1);
    let shadowed_import_answer = answer("src/lib.rs", &lib, "selected");
    assert_eq!(
        shadowed_import_answer.resolution.binding().targets().len(),
        1
    );
}

#[test]
#[hardwon("#11281: narrowing module-walk facts dropped include import precedence")]
fn included_imports_keep_explicit_precedence_over_globs() {
    let source = r#"mod explicit { pub fn pick() {} }
mod glob { pub fn pick() {} pub fn via_glob() {} }
include!("imports.rs");
pub fn run() { pick(); via_glob(); }
"#;
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"include_imports\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", source)
        .file(
            "src/imports.rs",
            "use crate::glob::*; use crate::explicit::pick;\n",
        )
        .build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    for (spelling, suffix) in [("pick", ".explicit.pick"), ("via_glob", ".glob.via_glob")] {
        let site = reference_site(source, spelling);
        let answers = resolve_point_answers(&analyzer, &fixture.file("src/lib.rs"), &site);
        assert_eq!(answers.len(), 1);
        let answer = &answers[0];
        assert_eq!(
            answer.resolution.completion(),
            &ResolutionCompletion::Complete
        );
        assert_eq!(answer.resolution.binding().targets().len(), 1);
        assert_eq!(
            answer.definition_names.len(),
            1,
            "{:?}",
            answer.definition_names
        );
        assert!(
            answer.definition_names[0].1.ends_with(suffix),
            "{:?}",
            answer.definition_names
        );
    }
}

#[test]
fn rust_2018_macro_reexport_import_binds_exact_declaration() {
    let (fixture, other) = rust_2018_macro_reexport_project();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    let imported_start = other.rfind("m!()").unwrap();
    let site = rust_2018_reexport_site(other, imported_start);
    let answer = resolve_point_answers(&analyzer, &fixture.file("src/other.rs"), &site)
        .into_iter()
        .next()
        .expect("imported macro reference has one selected answer");
    assert_eq!(
        answer.resolution.binding().completion(),
        &ResolutionCompletion::Complete
    );
    assert_eq!(answer.resolution.binding().targets().len(), 1);
    assert_eq!(answer.definition_names.len(), 1);
    assert_eq!(
        answer.resolution.binding().targets()[0],
        answer.definition_names[0].0,
        "the canonical binding and displayed definition name the same declaration site"
    );
    assert_eq!(answer.definition_names[0].1, "macro_reexport.macros.m");
}

#[test]
#[ignore = "finds real bug (#4938): path-qualified macro through a pub(crate) use re-export is unresolved"]
fn rust_2018_macro_reexport_qualified_path_resolves_exact_declaration() {
    let (fixture, other) = rust_2018_macro_reexport_project();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    let imported_start = other.rfind("m!()").unwrap();
    let imported_site = rust_2018_reexport_site(other, imported_start);
    let imported_answer =
        resolve_point_answers(&analyzer, &fixture.file("src/other.rs"), &imported_site)
            .into_iter()
            .next()
            .expect("imported macro reference has one selected answer");

    let qualified_start = other.find("crate::macros::m!()").unwrap() + "crate::macros::".len();
    let qualified_site = rust_2018_reexport_site(other, qualified_start);
    let qualified_answer =
        resolve_point_answers(&analyzer, &fixture.file("src/other.rs"), &qualified_site)
            .into_iter()
            .next()
            .expect("qualified macro reference has one selected answer");
    assert_eq!(
        qualified_answer.resolution.binding().completion(),
        &ResolutionCompletion::Complete
    );
    assert_eq!(
        qualified_answer.resolution.binding().targets(),
        imported_answer.resolution.binding().targets(),
        "qualified path must bind to the imported macro's exact declaration site"
    );
    assert_eq!(
        qualified_answer.definition_names,
        imported_answer.definition_names
    );
}

#[test]
fn native_definition_retains_canonical_ambiguity_when_display_units_coincide() {
    let source = "pub fn left() {}\npub fn right() {}\npub fn caller() { left(); right(); }\n";
    let (fixture, analyzer) = rust_source_project(source);
    let file = fixture.file("src/lib.rs");
    let left_site = reference_site(source, "left");
    let right_site = reference_site(source, "right");
    let mut left = resolve_point_answers(&analyzer, &file, &left_site);
    let mut right = resolve_point_answers(&analyzer, &file, &right_site);
    assert_eq!(left.len(), 1);
    assert_eq!(right.len(), 1);
    let left = left.pop().unwrap();
    let mut right = right.pop().unwrap();
    assert_eq!(left.resolution.binding().targets().len(), 1);
    assert_eq!(right.resolution.binding().targets().len(), 1);
    assert_ne!(
        left.resolution.binding().targets(),
        right.resolution.binding().targets()
    );

    // Exercise the adapter's lossy-presentation boundary on hand-built
    // answers, so this case stays pinned whatever the producer crosswalk
    // projects. Both answers keep their real, distinct canonical binding
    // evidence.
    assert_eq!(left.definitions.len(), 1);
    right.definitions = left.definitions.clone();
    let repeated_left = || {
        SelectedRustReferenceAnswer::new(
            left.boundary_import_names.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            left.enumeration.clone(),
            Vec::new(),
            Default::default(),
            left.resolution.clone(),
            left.definitions.clone(),
            left.lexical_definitions.clone(),
            left.definition_names.clone(),
            Vec::new(),
            (),
        )
    };
    assert_eq!(
        left.resolution.binding().completion(),
        &ResolutionCompletion::Complete
    );
    assert_eq!(
        right.resolution.binding().completion(),
        &ResolutionCompletion::Complete
    );
    let single = adapt_definition_answer(
        &left_site,
        vec![repeated_left(), repeated_left()],
        ResolutionCompletion::Complete,
        false,
        false,
        false,
    );
    assert_eq!(single.status, DefinitionLookupStatus::Resolved);
    assert_eq!(single.definitions.len(), 1);
    let outcome = adapt_definition_answer(
        &left_site,
        vec![left, right],
        ResolutionCompletion::Complete,
        false,
        false,
        false,
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:#?}"
    );
}

#[test]
fn native_definition_withdraws_only_the_alternative_that_has_no_unit() {
    // `WithoutUnit` is one alternative's own answer: the parser recorded the
    // source declaration but published no `CodeUnit` and no lexical binder for
    // it, so that alternative is out of both vocabularies. The point used to
    // refuse the whole answer for it and publish nothing, throwing away the
    // alternatives that did project. It withdraws itself instead, exactly as
    // the reverse batch does, and only a point where every alternative
    // withdrew is unavailable.
    let source = "pub fn target() {}\npub fn caller() { target(); }\n";
    let (fixture, analyzer) = rust_source_project(source);
    let file = fixture.file("src/lib.rs");
    let unit = analyzer
        .get_definitions("native_points.target")
        .into_iter()
        .next()
        .expect("target declares a unit");
    let site = reference_site(source, "target");
    let without_unit = || {
        (
            SemanticId::for_test("native-points-without-unit"),
            SelectedRustSourceDefinition::WithoutUnit {
                source_file: file.clone(),
                declaration_range: None,
            },
        )
    };

    let answered = adapt_declaration_value(
        &site,
        SelectedResolutionOperationOutcome::Native(
            SelectedRustSourceDefinitionProjection::Complete(vec![
                without_unit(),
                (
                    SemanticId::for_test("native-points-unit"),
                    SelectedRustSourceDefinition::Unit(unit.clone(), None),
                ),
            ]),
        ),
    );
    assert_eq!(
        answered.definitions,
        vec![unit],
        "the projecting alternative is the answer: {answered:#?}"
    );
    assert_eq!(
        answered.status,
        DefinitionLookupStatus::Resolved,
        "{answered:#?}"
    );

    let withdrawn = adapt_declaration_value(
        &site,
        SelectedResolutionOperationOutcome::Native(
            SelectedRustSourceDefinitionProjection::Complete(vec![without_unit()]),
        ),
    );
    assert!(withdrawn.definitions.is_empty(), "{withdrawn:#?}");
    assert_eq!(
        withdrawn.status,
        DefinitionLookupStatus::Unavailable,
        "{withdrawn:#?}"
    );
}

fn resolve_point_answers(
    analyzer: &RustAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    site: &ResolvedReferenceSite,
) -> Vec<SelectedRustReferenceAnswer> {
    let cancellation = CancellationToken::default();
    let snapshots = analyzer.inner.selected_workspace_snapshots();
    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
    let SelectedResolutionOverlayInputsOutcome::Ready {
        masks,
        content_mounts,
    } = analyzer
        .inner
        .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), &cancellation)
        .unwrap()
    else {
        panic!("point overlay publication must be ready");
    };
    let input = SelectedResolutionOperationInput::new(
        analyzer.inner.project(),
        analyzer.inner.workspace_id(),
        snapshots.as_ref(),
        &languages,
        &masks,
    )
    .with_content_mounts(content_mounts);
    let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = analyzer
        .inner
        .analyzer_store()
        .open_selected_resolution_operation(input, &cancellation)
        .unwrap()
    else {
        panic!("native point operation must open")
    };
    let outcome = operation
        .resolve_rust_reference_for_caller_bounded(
            file.rel_path(),
            &SelectedSemanticLocator::for_reference_range(
                "rust",
                rel_path_string(file),
                site.focus_start_byte,
                site.focus_end_byte,
            ),
            ReceiverAnalysisBudget::default(),
            &cancellation,
            &mut SelectedResolutionContextMetrics,
            &mut ResolutionBatchMetrics::default(),
        )
        .unwrap();
    let BoundedResolution::Complete {
        value:
            SelectedRustCallerReferenceOutcome::Operation(SelectedResolutionOperationOutcome::Native(
                SelectedResolutionLocated::Found(answers),
            )),
        ..
    } = outcome
    else {
        panic!("native point alternatives must publish together")
    };
    answers
}

#[test]
fn native_import_alternatives_share_one_terminal_budget_and_cancellation() {
    let source = "pub mod provider { pub struct Target {} pub const Target: usize = 1; }\nuse crate::provider::Target;\n";
    let (fixture, analyzer) = rust_source_project(source);
    let file = fixture.file("src/lib.rs");
    let site = reference_site(source, "Target");
    let tree = rust_tree(source);
    let run = |budget, cancellation: Option<CancellationToken>| {
        resolve_rust_definition_bounded(BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget,
            cancellation: cancellation.as_ref(),
        })
    };
    // An analyzer's first selected operation charges more receiver-analysis
    // work than its later ones. Measured on this tree at HEAD: cold
    // (setup_nodes 0, resolution_rounds 17, scope_nodes 696), warm
    // (0, 15, 673) and identical on every operation after the first. The
    // difference is the R3 typed-frontier reads that the first operation
    // populates. The exact-budget property below is about one steady-state
    // operation, so discard the cold operation before measuring.
    let BoundedResolution::Complete { .. } = run(ReceiverAnalysisBudget::default(), None) else {
        panic!("default import-alternative budget must complete")
    };
    let BoundedResolution::Complete { value, work } = run(ReceiverAnalysisBudget::default(), None)
    else {
        panic!("default import-alternative budget must complete")
    };
    assert_eq!(
        value.status,
        DefinitionLookupStatus::Ambiguous,
        "{value:#?}"
    );
    assert_eq!(value.definitions.len(), 2);
    let exact = ReceiverAnalysisBudget {
        max_summary_expansions: work.summary_expansions,
        max_resolution_rounds: work.resolution_rounds,
        ..ReceiverAnalysisBudget::default()
    };
    assert_eq!(complete_definition(run(exact, None)).definitions.len(), 2);
    assert!(work.resolution_rounds > 0);
    assert!(matches!(
        run(
            ReceiverAnalysisBudget {
                max_resolution_rounds: work.resolution_rounds - 1,
                ..exact
            },
            None
        ),
        BoundedResolution::Exceeded {
            limit: ReceiverBudgetLimit::ResolutionRounds,
            ..
        }
    ));

    // Sweep into resolution, including cancellation after earlier alternatives
    // have produced provisional definitions. Every terminal reply drops them.
    let mut cancelled_with_resolution_work = false;
    for checks in [1, 32, 128, 512, 2048, 8192] {
        let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
        match run(exact, Some(cancellation)) {
            BoundedResolution::Cancelled { work } => {
                cancelled_with_resolution_work |= work.resolution_rounds > 0;
            }
            BoundedResolution::Complete { value, .. } => assert_eq!(value.definitions.len(), 2),
            BoundedResolution::Exceeded { limit, .. } => panic!("cancellation exceeded {limit:?}"),
            BoundedResolution::Unavailable { reason, .. } => {
                panic!("cancellation input unavailable: {reason}")
            }
        }
    }
    assert!(cancelled_with_resolution_work);
}

#[test]
#[hardwon("93470ac55fe9: stale supplied source text resolved offsets against selected content")]
fn native_points_reject_text_from_a_different_selected_source() {
    let disk_source = "pub fn old_target() -> bool { true }\npub fn new_target() -> usize { 1 }\nfn caller() { new_target(); }\n";
    let supplied_source = "pub fn old_target() -> bool { true }\npub fn new_target() -> usize { 1 }\nfn caller() { old_target(); }\n";
    let (fixture, analyzer) = rust_source_project(disk_source);
    let file = fixture.file("src/lib.rs");
    let site = reference_site(supplied_source, "old_target");
    assert_eq!(
        site.focus_start_byte,
        disk_source.rfind("new_target").unwrap()
    );
    let tree = rust_tree(supplied_source);
    let query = BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: supplied_source,
        tree: Some(&tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    };
    let definition = complete_definition(resolve_rust_definition_bounded(query));
    assert_eq!(
        definition.status,
        DefinitionLookupStatus::Unavailable,
        "{definition:#?}"
    );
    assert!(
        definition
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "native_source_mismatch")
    );
    assert!(definition.definitions.is_empty());
    assert!(definition.lexical_definition.is_none());
    let ty = complete_type(resolve_rust_type_bounded(query));
    assert_eq!(ty.status, TypeLookupStatus::Unavailable, "{ty:#?}");
    assert!(
        ty.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "native_source_mismatch")
    );
    assert!(ty.types.is_empty());
}

#[test]
fn native_receiver_self_keeps_receiver_metadata_and_reference_type() {
    let source = concat!(
        "pub struct Service;\n",
        "impl Service {\n",
        "    fn method(&self) -> &Service { self }\n",
        "}\n",
    );
    let definition = complete_definition(run_definition(
        source,
        "self",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(definition.status, DefinitionLookupStatus::Resolved);
    assert!(definition.definitions.is_empty());
    let lexical = definition
        .lexical_definition
        .expect("&self definition retains lexical receiver metadata");
    assert_eq!(lexical.identifier, "self");
    assert_eq!(lexical.kind, DeclarationKind::ReceiverParameter);

    let type_outcome = complete_type(run_type(
        source,
        "self",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(type_outcome.status, TypeLookupStatus::Resolved);
    assert_eq!(type_outcome.types.len(), 1);
    assert_eq!(type_outcome.types[0].definitions.len(), 1);
    assert_eq!(
        type_outcome.types[0].fqn,
        format!("&{}", type_outcome.types[0].definitions[0].fq_name())
    );
}

#[test]
fn native_type_does_not_lie_about_async_callable_results() {
    let source = concat!(
        "pub async fn unit() {}\n",
        "pub fn caller() {\n",
        "    unit();\n",
        "}\n",
    );
    let definition = complete_definition(run_definition(
        source,
        "unit",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(definition.status, DefinitionLookupStatus::Resolved);
    assert_eq!(definition.definitions.len(), 1);
    assert_eq!(definition.definitions[0].short_name(), "unit");

    let outcome = complete_type(run_type(
        source,
        "unit",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(outcome.status, TypeLookupStatus::Incomplete);
    assert!(outcome.types.is_empty());
}

#[test]
fn native_type_observes_self_type_identity_across_impls() {
    let source = concat!(
        "pub struct Service;\n",
        "impl Service { fn first(&self) -> Self { Service } }\n",
        "impl Service { fn second(&self) -> Self { self.first() } }\n",
    );
    let outcome = complete_type(run_type(
        source,
        "Self",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    // The transfer remains the sole producer; its occurrence observation exposes the type.
    assert_eq!(outcome.status, TypeLookupStatus::Resolved, "{outcome:#?}");
    assert_eq!(outcome.types.len(), 1, "{outcome:#?}");
    assert_eq!(outcome.types[0].definitions.len(), 1, "{outcome:#?}");
    assert_eq!(outcome.types[0].definitions[0].identifier(), "Service");
    assert!(outcome.diagnostics.is_empty(), "{outcome:#?}");
}

#[test]
#[hardwon("450bbbd3ebdf: definition selections were omitted from native traces")]
fn native_definition_trace_projects_units_without_claiming_rejection_coverage() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::TraceCandidateRef;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::TraceCompleteness;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

    let source = "pub struct Item; fn run(_: Item) {}";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let file = project.file("src/lib.rs");
    let start = source.rfind("Item").expect("fixture reference");
    let (outcome, trace) = resolve_definition_batch_with_trace(
        workspace.analyzer(),
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 4),
        }],
        file,
        Arc::from(source),
        &CancellationToken::new(),
    )
    .pop()
    .expect("one request");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:?}"
    );
    assert_eq!(trace.completeness, TraceCompleteness::SelectionOnly);
    let selected = trace
        .selected()
        .map(|row| match &row.candidate {
            TraceCandidateRef::Unit(unit) => unit.clone(),
            other => panic!("expected workspace definition, got {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(selected, outcome.definitions);
    assert_eq!(selected.len(), 1);
}

#[test]
fn native_cfg_activation_filters_declarations_and_body_references_on_disk_and_overlay() {
    for manifest in [false, true] {
        for (predicate, expected) in [
            ("test", DefinitionLookupStatus::Resolved),
            ("not(test)", DefinitionLookupStatus::NoDefinition),
            (
                "feature = \"not_configured\"",
                DefinitionLookupStatus::NoDefinition,
            ),
            ("custom_cfg", DefinitionLookupStatus::Incomplete),
        ] {
            let source = format!(
                "#[cfg({predicate})]\npub fn gated() {{ target(); }}\npub fn target() {{}}\npub fn caller() {{ gated(); }}\n"
            );
            let mut project =
                InlineTestProject::with_language(Language::Rust).file("src/lib.rs", &source);
            if manifest {
                project = project.file(
                    "Cargo.toml",
                    "[package]\nname = \"cfg_case\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
                );
            }
            let fixture = project.build();
            let disk = RustAnalyzer::new(fixture.project_dyn());
            let file = fixture.file("src/lib.rs");
            for overlay in [false, true] {
                let selected_source = if overlay {
                    format!("// overlay\n{source}")
                } else {
                    source.clone()
                };
                let analyzer = if overlay {
                    let project = Arc::new(OverlayProject::new(fixture.project_dyn()));
                    assert!(project.set(file.abs_path(), selected_source.clone()));
                    disk.clone_with_project(Arc::new(project.snapshot()) as Arc<dyn Project>)
                } else {
                    disk.clone_with_project(fixture.project_dyn())
                };
                let _declarations = analyzer.declarations(&file);
                let tree = rust_tree(&selected_source);
                for spelling in ["gated();", "target();"] {
                    let start = selected_source.find(spelling).unwrap();
                    let length = if spelling == "gated();" { 5 } else { 6 };
                    let site = reference_site_from_range(&selected_source, start, start + length);
                    let outcome = complete_definition(resolve_rust_definition_bounded(
                        BoundedReceiverQuery {
                            analyzer: &analyzer,
                            file: &file,
                            source: &selected_source,
                            tree: Some(&tree),
                            site: &site,
                            budget: ReceiverAnalysisBudget::default(),
                            cancellation: None,
                        },
                    ));
                    let expected = if predicate == "custom_cfg" && spelling == "target();" {
                        DefinitionLookupStatus::Resolved
                    } else {
                        expected
                    };
                    assert_eq!(
                        outcome.status, expected,
                        "manifest={manifest}, overlay={overlay}, predicate={predicate}, spelling={spelling}: {outcome:#?}"
                    );
                    assert_eq!(
                        outcome.definitions.len(),
                        usize::from(expected == DefinitionLookupStatus::Resolved),
                        "{outcome:#?}"
                    );
                    if predicate == "custom_cfg" && spelling == "target();" {
                        assert!(
                            outcome
                                .diagnostics
                                .iter()
                                .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
                            "{outcome:#?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[hardwon("#4481: an undecidable site cfg does not block a resolved Rust reference")]
fn native_unknown_site_cfg_resolves_with_condition_diagnostic() {
    let source = "#[cfg(miri)]\nfn caller() { target(); }\nfn target() {}\n";
    let start = source.find("target();").expect("call site");
    let site = reference_site_from_range(source, start, start + "target".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    let conditional = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "conditional_cfg")
        .expect("conditional answer diagnostic");
    assert!(conditional.message.contains("miri"), "{conditional:#?}");
}

#[test]
#[hardwon("#4481: a declaration with the same undecidable cfg as its reference is active")]
fn native_unknown_site_cfg_activates_same_cfg_candidate() {
    for condition in ["miri", "not(miri)"] {
        let source = format!(
            "#[cfg({condition})]\nfn target() {{}}\n#[cfg({condition})]\nfn caller() {{ target(); }}\n"
        );
        let start = source.find("target();").expect("call site");
        let site = reference_site_from_range(&source, start, start + "target".len());
        let outcome = complete_definition(run_definition_at_site(
            &source,
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ));

        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "condition={condition}: {outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
        assert_eq!(outcome.definitions[0].identifier(), "target");
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
            "condition={condition}: {outcome:#?}"
        );
    }
}

#[test]
#[hardwon("#4481: unrelated candidate cfg alternatives remain incomplete")]
fn native_unknown_site_cfg_keeps_conflicting_candidate_cfgs_incomplete() {
    let source = "#[cfg(compiler_a)] pub fn selected() {}\n#[cfg(not(compiler_a))] pub fn selected() {}\n#[cfg(miri)]\nfn caller() { selected(); }\n";
    let start = source.find("selected();").expect("call site");
    let site = reference_site_from_range(source, start, start + "selected".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:#?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#4481: a refuted site cfg remains inactive")]
fn native_refuted_site_cfg_stays_inactive() {
    let source =
        "#[cfg(target_pointer_width = \"0\")]\nfn caller() { target(); }\nfn target() {}\n";
    let start = source.find("target();").expect("call site");
    let site = reference_site_from_range(source, start, start + "target".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "inactive_cfg"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#4481: a known-false conjunct refutes a site cfg despite an unknown atom")]
fn native_compound_site_cfg_with_known_false_is_inactive() {
    let source = "#[cfg(all(target_pointer_width = \"0\", miri))]\nfn caller() { target(); }\nfn target() {}\n";
    let start = source.find("target();").expect("call site");
    let site = reference_site_from_range(source, start, start + "target".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::NoDefinition,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "inactive_cfg"),
        "{outcome:#?}"
    );
    assert!(
        !outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#4481: a satisfying unknown disjunct makes the site answer conditional")]
fn native_compound_site_cfg_with_unknown_disjunct_is_conditional() {
    let source = "#[cfg(any(target_pointer_width = \"0\", miri))]\nfn caller() { target(); }\nfn target() {}\n";
    let start = source.find("target();").expect("call site");
    let site = reference_site_from_range(source, start, start + "target".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    let diagnostic = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "conditional_cfg")
        .expect("conditional answer diagnostic");
    assert!(diagnostic.message.contains("miri"), "{diagnostic:#?}");
}

#[test]
#[hardwon("#4481: type lookup honors an undecidable reference-site cfg")]
fn native_type_at_unknown_site_cfg_is_conditional() {
    let source = "fn target() -> u8 { 1 }\n#[cfg(miri)]\nfn caller() { let _value = target(); }\n";
    let outcome = complete_type(run_type(
        source,
        "target",
        ReceiverAnalysisBudget::default(),
        None,
    ));

    assert_eq!(outcome.status, TypeLookupStatus::Resolved, "{outcome:#?}");
    assert_eq!(outcome.types.len(), 1, "{outcome:#?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("038671fb2434: a root import borrowed inventory from an inline module")]
fn native_root_import_does_not_borrow_an_inline_modules_inventory() {
    for suffix in [
        "fn use_type(_: Target) {}",
        "macro_rules! take { ($t:ty) => { fn use_type(_: $t) {} }; } take!(Target);",
    ] {
        let source =
            format!("mod inner {{ pub struct Target {{}} }} pub use inner::Target; {suffix}");
        let outcome = complete_definition(run_definition_at_site(
            &source,
            &reference_site(&source, "Target"),
            ReceiverAnalysisBudget::default(),
            None,
        ));
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{source}: {outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1);
    }
}

/// A root absent from the selected crate inventory stays an unindexed boundary:
/// Cargo target selection does not prove that an arbitrary external crate is absent.
#[test]
#[hardwon(
    "038671fb2434: a missing crate import was reported as a closed miss without index evidence"
)]
fn native_missing_import_keeps_an_unindexed_boundary() {
    let source = "mod sibling { pub struct Item; } use external::Item; fn use_type(_: Item) {}";
    let outcome = complete_definition(run_definition_at_site(
        source,
        &reference_site(source, "Item"),
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(outcome.definitions.is_empty());
}

/// `use inner::Err` binds the enum in the type namespace only, so the
/// workspace declares no bare callable value `Err`. rustc resolves the call
/// through the std prelude's `Result::Err`, which Bifrost does not index: an
/// unindexed boundary, not a proved absence.
#[test]
#[hardwon("038671fb2434: an imported enum variant was misclassified as a bare callable value")]
fn native_imported_enum_has_no_bare_callable_value() {
    let source =
        "mod inner { pub enum Err<E> { Error(E) } } use inner::Err; fn call() { Err(()); }";
    let outcome = complete_definition(run_definition_at_site(
        source,
        &reference_site(source, "Err"),
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(outcome.definitions.is_empty());
}

#[test]
#[hardwon("28289e10b43a: macro evidence was lost from an open export inventory")]
#[hardwon("#7040: a public diagnostic exposed a store-local blob row id")]
#[hardwon("#14199: public macro evidence exposed a parser-local occurrence ID")]
fn native_open_export_inventory_carries_macro_evidence() {
    let source = "mod provider { generate!(); } use crate::provider::Missing;";
    let query = |unrelated_first| {
        let mut project = InlineTestProject::with_language(Language::Rust);
        if unrelated_first {
            project = project.file("src/aaa.rs", "pub fn probe() { absent(); }");
        }
        let fixture = project.file("src/lib.rs", source).build();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                fixture.project_dyn().as_ref(),
            )
            .unwrap();
        if unrelated_first {
            // Blob row ids are store-local and allocated as max(id) + 1. Reserve
            // a high id before the build so this store's src/lib.rs blob id
            // cannot coincide with the other store's, whatever order parallel
            // indexing allocates in. The row's language is read by no analyzer.
            context
                .store
                .conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO blobs(id, blob_oid, lang, generation) \
                     VALUES(1000, '0000000000000000000000000000000000000001', 'shift_test', 0)",
                    [],
                )
                .unwrap();
        }
        let analyzer = RustAnalyzer::new_with_config_store_context(
            fixture.project_dyn(),
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        if unrelated_first {
            let unrelated_source = "pub fn probe() { absent(); }";
            let unrelated_file = fixture.file("src/aaa.rs");
            let unrelated_tree = rust_tree(unrelated_source);
            let _ = complete_definition(resolve_rust_definition_bounded(
                crate::analyzer::rust::test_support::bounded_receiver_query(
                    &analyzer,
                    &unrelated_file,
                    unrelated_source,
                    Some(&unrelated_tree),
                    &reference_site(unrelated_source, "absent"),
                    ReceiverAnalysisBudget::default(),
                    None,
                ),
            ));
        }
        let file = fixture.file("src/lib.rs");
        let tree = rust_tree(source);
        let outcome = complete_definition(resolve_rust_definition_bounded(
            crate::analyzer::rust::test_support::bounded_receiver_query(
                &analyzer,
                &file,
                source,
                Some(&tree),
                &reference_site(source, "Missing"),
                ReceiverAnalysisBudget::default(),
                None,
            ),
        ));
        let connection = analyzer.analyzer_store().active_read_conn().unwrap();
        let blob: i64 = connection
            .query_row(
                "SELECT blob.id FROM workspace_file_versions AS file \
             JOIN blobs AS blob ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid \
               AND blob.parse_variant=x'' \
             WHERE file.lang='rust' AND file.rel_path='src/lib.rs' \
             ORDER BY file.valid_from DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (outcome, blob)
    };
    let (outcome, first_blob) = query(false);
    let (shifted, shifted_blob) = query(true);
    assert_ne!(
        first_blob, shifted_blob,
        "the two stores must allocate different blob IDs"
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    let diagnostic = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.kind == "UnsupportedMacroGeneratedModule")
        .unwrap_or_else(|| {
            panic!("open inventory must retain its invocation evidence: {outcome:#?}")
        });
    let shifted_diagnostic = shifted
        .diagnostics
        .iter()
        .find(|candidate| candidate.kind == "UnsupportedMacroGeneratedModule")
        .expect("shifted store must retain the same macro diagnostic");
    assert_eq!(diagnostic.message, shifted_diagnostic.message);
    let detail: serde_json::Value = serde_json::from_str(&diagnostic.message).unwrap();
    let evidence = &detail["evidence"][0];
    assert_eq!(evidence["member_path"], "src/lib.rs", "{detail}");
    assert!(evidence.get("member_blob").is_none(), "{detail}");
    assert!(evidence.get("invocation_occurrence").is_none(), "{detail}");
    assert_eq!(evidence["invocation"]["path"], "src/lib.rs", "{detail}");
    assert_eq!(evidence["invocation"]["line"], 1, "{detail}");
    assert_eq!(evidence["invocation"]["column"], 16, "{detail}");
    assert_eq!(evidence["replay_covered"], false, "{detail}");
}

/// A broken local glob keeps lexical resolution incomplete, while the exact
/// Cargo dependency still places the crate root route.
#[hardwon("#4460: incomplete local import facts hid an exact workspace dependency route")]
#[test]
fn an_incomplete_local_import_keeps_exact_workspace_dependency_routes() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"helper\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nhelper = { path = \"../helper\" }\n",
            ),
            (
                "helper/Cargo.toml",
                "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "helper/src/lib.rs",
                "pub struct Thing;\nimpl Thing { pub fn make() -> Self { Self } }\n",
            ),
            ("app/src/lib.rs", "pub mod orphan;\n"),
            (
                "app/src/orphan.rs",
                "use crate::missing::*;\npub fn caller() { let _ = helper::Thing::make(); }\n",
            ),
        ],
        "app/src/orphan.rs",
        "helper::Thing::make()",
        "make",
    );
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "make"),
        "the selected Cargo dependency route supplies the target: {outcome:#?}"
    );
}

#[test]
#[hardwon("#4460: a local module alias hid a declared external HMAC route")]
fn a_local_module_alias_keeps_an_external_import_boundary() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nring = \"0.17\"\n",
            ),
            (
                "src/lib.rs",
                "pub(crate) mod dnssec { pub(crate) use ring_impl as ring_like; mod ring_impl { pub(crate) use ring::hmac; } }\npub fn caller() { let _ = dnssec::ring_like::hmac::HMAC_SHA256; }\n",
            ),
        ],
        "src/lib.rs",
        "HMAC_SHA256",
        "HMAC_SHA256",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "unindexed_import_boundary"),
        "the local alias must reach the declared but unindexed external crate: {outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "the external terminal must not be called an unplaced workspace route: {outcome:#?}"
    );
}

/// Workspace crate re-exports, inherited Cargo aliases, and a selected module
/// import all use the same persisted route rows as direct crate names.
#[hardwon("#4460: workspace re-export and imported module roots were not placed")]
#[test]
fn workspace_reexports_and_imported_modules_keep_their_selected_routes() {
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\", \"facade\", \"helper\"]\nresolver = \"2\"\n[workspace.dependencies]\nbackend = { package = \"helper\", path = \"helper\" }\n",
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbackend.workspace = true\nfacade = { path = \"../facade\" }\n",
        ),
        (
            "facade/Cargo.toml",
            "[package]\nname = \"facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nhelper = { path = \"../helper\" }\n",
        ),
        (
            "helper/Cargo.toml",
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "helper/src/lib.rs",
            "pub mod registry { pub struct SpanRef; }\npub struct Thing;\nimpl Thing { pub fn make() -> Self { Self } }\n",
        ),
        ("facade/src/lib.rs", "pub use helper as milli;\n"),
        (
            "app/src/lib.rs",
            "use backend::registry::{self};\npub fn caller(_: registry::SpanRef) { let _: Option<backend::registry::SpanRef>; let _ = backend::Thing::make(); let _ = facade::milli::Thing::make(); }\n",
        ),
    ];
    for (marker, name, expected_terminal) in [
        ("backend::Thing::make()", "make", "make"),
        ("backend::registry::SpanRef", "SpanRef", "SpanRef"),
        ("facade::milli::Thing::make()", "make", "make"),
        ("registry::SpanRef", "SpanRef", "SpanRef"),
    ] {
        let outcome = definition_in_workspace(&files, "app/src/lib.rs", marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{marker}: {outcome:#?}"
        );
        assert!(
            outcome
                .definitions
                .iter()
                .any(|definition| definition.terminal_name() == expected_terminal),
            "{marker}: {outcome:#?}"
        );
    }
}

#[test]
#[hardwon("#4460: an excluded manifest disabled inherited workspace backend type routes")]
fn inherited_renamed_workspace_crate_routes_nested_backend_types() {
    const FILES: &[(&str, &str)] = &[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\", \"candle-nn\", \"candle-core\"]\nexclude = [\"candle-book\"]\nresolver = \"2\"\n[workspace.package]\nedition = \"2021\"\n[workspace.dependencies]\ncandle = { package = \"candle-core\", path = \"candle-core\" }\n",
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncandle-nn = { path = \"../candle-nn\" }\n",
        ),
        (
            "candle-nn/Cargo.toml",
            "[package]\nname = \"candle-nn\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncandle = { workspace = true }\n",
        ),
        (
            "candle-core/Cargo.toml",
            "[package]\nname = \"candle-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "candle-nn/src/lib.rs",
            "pub use candle::npy::NpzTensors;\npub trait SimpleBackend {}\nimpl SimpleBackend for candle::npy::NpzTensors {}\npub fn load_backend() -> candle::npy::NpzTensors { candle::npy::NpzTensors }\n",
        ),
        (
            "app/src/lib.rs",
            "pub fn use_backend(_: candle_nn::NpzTensors) { let _ = candle_nn::load_backend(); }\n",
        ),
        ("candle-core/src/lib.rs", "pub mod npy;\n"),
        ("candle-core/src/npy.rs", "pub struct NpzTensors;\n"),
        (
            "candle-book/Cargo.toml",
            "[package]\nname = \"candle-book\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
        ),
        ("candle-book/src/lib.rs", "pub fn excluded() {}\n"),
    ];
    let outcome = definition_in_workspace(
        FILES,
        "app/src/lib.rs",
        "candle_nn::NpzTensors",
        "NpzTensors",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "NpzTensors"),
        "{outcome:#?}"
    );
    let dependency_surface = definition_in_workspace(
        FILES,
        "app/src/lib.rs",
        "candle_nn::load_backend()",
        "load_backend",
    );
    assert_eq!(
        dependency_surface.status,
        DefinitionLookupStatus::Resolved,
        "{dependency_surface:#?}"
    );
    assert!(
        dependency_surface
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "dependency source routes stay inside the selected Cargo graph: {dependency_surface:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );

    let inherited_import = definition_in_workspace(
        FILES,
        "candle-nn/src/lib.rs",
        "impl SimpleBackend for candle::npy::NpzTensors",
        "NpzTensors",
    );
    assert_eq!(
        inherited_import.status,
        DefinitionLookupStatus::Resolved,
        "{inherited_import:#?}"
    );
    assert!(
        inherited_import
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "NpzTensors"),
        "{inherited_import:#?}"
    );
}

fn definition_at_name(source: &str, marker: &str, name: &str) -> DefinitionLookupOutcome {
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("{marker:?} is absent from fixture"))
        + marker.find(name).expect("marker contains the name");
    let site = reference_site_from_range(source, start, start + name.len());
    complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ))
}

#[test]
fn rust_supertrait_callable_members_preserve_ambiguity_and_open_bounds() {
    let source = "pub trait Base { fn base() -> Self; } pub trait Mid: Base {} pub trait Other { fn base() -> Self; } pub trait Sub: Mid + Other {} pub fn made<T: Sub>() -> T { T::base() }";
    let outcome = definition_at_name(source, "T::base()", "base");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:#?}"
    );
    let mut names = outcome
        .definitions
        .iter()
        .map(CodeUnit::fq_name)
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        ["native_points.Base.base", "native_points.Other.base"]
    );
    let source = "pub trait Base { fn base() -> Self; } pub trait Sub: Base + external::Unknown {} pub fn made<T: Sub>() -> T { T::base() }";
    let outcome = definition_at_name(source, "T::base()", "base");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert_eq!(
        outcome
            .definitions
            .iter()
            .map(CodeUnit::fq_name)
            .collect::<Vec<_>>(),
        ["native_points.Base.base"],
        "{outcome:#?}"
    );
}

#[test]
fn rust_supertrait_callable_cycle_stays_incomplete() {
    let source = "pub trait Left: Right {} pub trait Right: Left {} pub fn caller<T: Left>() { T::missing(); }";
    let outcome = definition_at_name(source, "T::missing()", "missing");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(outcome.definitions.is_empty(), "{outcome:#?}");
}

#[test]
#[hardwon(
    "68a733004b58: alias enum variant origins collided and lost their distinct projection outputs"
)]
fn native_aliased_enum_variant_field_preserves_projection_origins() {
    let source = "enum Error { Entry { value: u32 } }\ntype Alias = Error;\nfn make(value: u32) -> Alias { Alias::Entry { value } }\n";
    let outcome = complete_definition(run_definition_at_site(
        source,
        &reference_site(source, "value"),
        brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.fq_name().contains("Error.Entry.value")),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .lexical_definition
            .as_ref()
            .is_some_and(|definition| definition.kind == DeclarationKind::Parameter),
        "{outcome:#?}"
    );
}

#[hardwon("5a808be07866: a standalone qualified type path lacked a complete definition binding")]
#[test]
fn native_standalone_qualified_type_has_complete_binding() {
    let source = "pub mod model { pub struct Item; } fn local() { use crate::model as alias; let _: alias::Item; }";
    let start = source.rfind("Item").unwrap();
    let site = reference_site_from_range(source, start, start + 4);
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("6c1755ea3ccb: a second declaration sharing one parser unit lost its definition result")]
fn native_definition_projects_duplicate_source_declarations_to_their_shared_unit() {
    // `resolution_definition_unit_crosswalks` is injective on `unit_key`, so
    // the second of two declarations that share one `CodeUnit` holds no
    // crosswalk row. The projection reads the parser's own declaration-to-unit
    // relation for it instead, so both targets project and the point publishes
    // the one unit they name, with the canonical ambiguity the two distinct
    // target semantics carry. This used to refuse the whole point with
    // `MissingDefinitionUnit` and publish no definition at all.
    let source = concat!(
        "pub fn target() {}\n",
        "pub fn target() {}\n",
        "pub fn caller() { target(); }\n",
    );
    let outcome = complete_definition(run_definition(
        source,
        "target",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome
            .definitions
            .iter()
            .map(CodeUnit::fq_name)
            .collect::<Vec<_>>(),
        ["native_points.target"],
        "{outcome:#?}"
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Ambiguous,
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "e6c2d7c92da5: a parent declaration failed to shadow a glob re-export in qualified lookup"
)]
fn native_definition_parent_module_shadows_a_glob_reexport() {
    let source = concat!(
        "pub mod outer {\n",
        "    mod execution { pub mod plan { pub struct Marker; } }\n",
        "    pub mod search {\n",
        "        use super::execution::plan::Marker;\n",
        "        mod execution {}\n",
        "        pub fn marker() -> Marker { Marker }\n",
        "    }\n",
        "    pub use execution::*;\n",
        "    pub use search::*;\n",
        "}\n",
    );
    let start = source.find("super::execution").unwrap() + "super::".len();
    let site = reference_site_from_range(source, start, start + "execution".len());
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(
        outcome
            .definitions
            .iter()
            .map(CodeUnit::fq_name)
            .collect::<Vec<_>>(),
        ["native_points.outer.execution"],
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "e6c2d7c92da5: a Rust glob incorrectly competed with a nearer binder in the module that wrote it"
)]
fn native_definition_ranks_a_glob_below_a_nearer_binder_in_its_own_scope() {
    // A glob import is the weakest binder Rust has, and the shadow belongs to
    // the module that wrote the glob. `host` globs `other` and also declares
    // its own `shared`, so `shared` in `host` is the declared one and the
    // glob offers nothing; `Far`, which `host` does not declare, still comes
    // through the glob. `child` reads both through `use super::*;`.
    //
    // `host::local` writes `use crate::other::Far;` inside a function. That
    // binding is scoped to the function, so it must not switch the module's
    // glob off for `child::far`. A shadow test keyed by module alone would do
    // exactly that: `rust_crate_imports` records the row under `host`, and
    // only its binder scope separates it from a module-level `use`. This is
    // `data/src/dim/tree.rs`, which globs `sym::*` and holds a function-local
    // `use super::super::sym::SymbolValues;`.
    let source = concat!(
        "pub mod other {\n",
        "    pub fn shared() -> u8 { 0 }\n",
        "    pub struct Far;\n",
        "}\n",
        "pub mod host {\n",
        "    use crate::other::*;\n",
        "\n",
        "    fn shared() -> u8 { 1 }\n",
        "\n",
        "    pub fn local() -> u8 {\n",
        "        use crate::other::Far;\n",
        "        let local_value = Far;\n",
        "        let _ = local_value;\n",
        "        0\n",
        "    }\n",
        "\n",
        "    pub mod child {\n",
        "        use super::*;\n",
        "\n",
        "        pub fn near() -> u8 { let near_call = shared(); near_call }\n",
        "\n",
        "        pub fn far() -> Far { let far_value = Far; far_value }\n",
        "    }\n",
        "}\n",
    );
    let site_after = |marker: &str, name: &str| {
        let at = source
            .find(marker)
            .unwrap_or_else(|| panic!("{marker:?} is absent from the fixture"));
        let start = at
            + source[at..]
                .find(name)
                .unwrap_or_else(|| panic!("{name:?} is absent after {marker:?}"));
        reference_site_from_range(source, start, start + name.len())
    };
    let answer = |site| {
        let outcome = complete_definition(run_definition_at_site(
            source,
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ));
        (
            outcome
                .definitions
                .iter()
                .map(CodeUnit::fq_name)
                .collect::<Vec<_>>(),
            outcome.status,
        )
    };

    // The globbing module declares `shared` itself, so the glob offers no
    // second answer and this is resolved, not ambiguous.
    assert_eq!(
        answer(site_after("let near_call = ", "shared")),
        (
            vec!["native_points.host.shared".to_owned()],
            DefinitionLookupStatus::Resolved
        )
    );
    // The glob still binds every name the module does not declare, and the
    // function-local `use Far` in `host::local` does not reach this far.
    assert_eq!(
        answer(site_after("let far_value = ", "Far")),
        (
            vec!["native_points.other.Far".to_owned()],
            DefinitionLookupStatus::Resolved
        )
    );
    // The function-local binding itself resolves where it is written.
    assert_eq!(
        answer(site_after("let local_value = ", "Far")),
        (
            vec!["native_points.other.Far".to_owned()],
            DefinitionLookupStatus::Resolved
        )
    );
}

#[test]
fn native_import_points_union_namespace_alternatives_on_disk_and_prepared_overlays() {
    for (source, expected_count) in [
        ("pub mod provider {}\nuse crate::provider::Target;\n", 0),
        (
            "pub mod provider { pub mod model {} pub use model::*; }\nuse crate::provider::Target;\n",
            0,
        ),
        (
            "pub mod provider { pub mod model { pub fn Target() {} } pub use model::Target; }\nuse crate::provider::Target as Alias;\n",
            1,
        ),
        (
            "pub mod provider { pub mod model { pub fn Target() {} } pub use model::*; }\nuse crate::provider::Target;\n",
            1,
        ),
        (
            "pub mod provider { pub mod model { pub fn Target() {} } pub mod left { pub use super::model::*; } pub mod right { pub use super::model::*; } pub use left::*; pub use right::*; }\nuse crate::provider::Target;\n",
            1,
        ),
        (
            "pub mod provider { pub struct Target {} }\nuse crate::provider::Target;\n",
            1,
        ),
        (
            "pub mod provider { pub struct Target {} }\nuse crate::provider::Target as Alias;\n",
            1,
        ),
        (
            "pub mod provider { pub struct Target {} pub const Target: usize = 1; }\nuse crate::provider::Target as Alias;\n",
            2,
        ),
    ] {
        let (fixture, disk) = rust_source_project(source);
        let file = fixture.file("src/lib.rs");
        let site = reference_site(source, "Target");
        let tree = rust_tree(source);
        assert_import_alternatives(&disk, &file, &site);
        let disk_result =
            complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
                analyzer: &disk,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            }));
        assert_eq!(
            disk_result.definitions.len(),
            expected_count,
            "{disk_result:#?}"
        );
        assert_eq!(
            disk_result.status,
            match expected_count {
                0 => DefinitionLookupStatus::NoDefinition,
                1 => DefinitionLookupStatus::Resolved,
                _ => DefinitionLookupStatus::Ambiguous,
            },
            "{disk_result:#?}"
        );
        assert_eq!(
            disk_result
                .definitions
                .iter()
                .map(|unit| unit.declaration_id())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            expected_count
        );

        // A content change forces the same source occurrence through transient
        // lowering rather than reusing the persisted lookup's range rows.
        let overlay_source = format!("// prepared overlay\n{source}");
        let overlay = Arc::new(OverlayProject::new(fixture.project_dyn()));
        assert!(overlay.set(file.abs_path(), overlay_source.clone()));
        let analyzer = disk.clone_with_project(Arc::new(overlay.snapshot()) as Arc<dyn Project>);
        assert!(!analyzer.declarations(&file).is_empty());
        let overlay_site = reference_site(&overlay_source, "Target");
        let overlay_tree = rust_tree(&overlay_source);
        assert_import_alternatives(&analyzer, &file, &overlay_site);
        let overlay_result =
            complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
                analyzer: &analyzer,
                file: &file,
                source: &overlay_source,
                tree: Some(&overlay_tree),
                site: &overlay_site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            }));
        assert_eq!(
            overlay_result.status, disk_result.status,
            "{overlay_result:#?}"
        );
        assert_eq!(
            overlay_result.definitions.len(),
            expected_count,
            "{overlay_result:#?}"
        );
        assert!(
            overlay_result
                .definitions
                .iter()
                .all(|unit| unit.terminal_name() == "Target")
        );
    }
}

#[hardwon("be76515b1bc3: unknown route evidence was mistaken for a closed empty namespace")]
#[test]
fn native_empty_namespace_keeps_unknown_routes_and_open_inventories_incomplete() {
    // An undeclared root is now a proved negative. Unknown activation keeps
    // these routes uncertain without relying on that former completeness gap.
    for source in [
        "#[cfg(unknown_configuration)] mod missing {}\nuse crate::missing::Target;\n",
        "#[cfg(unknown_configuration)] mod missing {}\npub mod provider { pub use crate::missing::*; }\nuse crate::provider::Target;\n",
        "#[cfg(unknown_configuration)] mod missing {}\npub mod provider { pub use crate::missing::Target; }\nuse crate::provider::Target;\n",
        "pub mod provider { include!(\"generated.rs\"); }\nuse crate::provider::Target;\n",
        "pub mod provider { generate!(); }\nuse crate::provider::Target;\n",
        "pub mod provider { #[cfg(unknown_configuration)] pub struct Target {} }\nuse crate::provider::Target;\n",
        "pub mod provider { pub mod model { include!(\"generated.rs\"); } pub use model::*; }\nuse crate::provider::Target;\n",
    ] {
        let (fixture, disk) = rust_source_project(source);
        let file = fixture.file("src/lib.rs");
        for overlay in [false, true] {
            let selected_source = if overlay {
                format!("// prepared overlay\n{source}")
            } else {
                source.to_owned()
            };
            let analyzer = if overlay {
                let project = Arc::new(OverlayProject::new(fixture.project_dyn()));
                assert!(project.set(file.abs_path(), selected_source.clone()));
                disk.clone_with_project(Arc::new(project.snapshot()) as Arc<dyn Project>)
            } else {
                disk.clone_with_project(fixture.project_dyn())
            };
            // Hydrate overlay facts even when this module has no declarations.
            let _declarations = analyzer.declarations(&file);
            let site = reference_site(&selected_source, "Target");
            let tree = rust_tree(&selected_source);
            let result =
                complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
                    analyzer: &analyzer,
                    file: &file,
                    source: &selected_source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                }));
            assert_eq!(
                result.status,
                DefinitionLookupStatus::Incomplete,
                "open route published as closed: overlay={overlay}, source={selected_source:?}, result={result:#?}"
            );
        }
    }
}

#[test]
#[hardwon("4bb46b89d2b1: an unrelated open module inventory made a selected Rust route incomplete")]
fn native_closed_namespace_uses_only_route_dependency_inventory_on_disk_and_overlay() {
    let source = "pub mod provider; pub mod hidden; use crate::provider::Target;\n";
    for (provider, expected_status) in [
        ("", DefinitionLookupStatus::NoDefinition),
        (
            "pub mod left { pub use super::right::*; } pub mod right { pub use super::left::*; } pub use left::*;",
            DefinitionLookupStatus::NoDefinition,
        ),
        ("pub struct Target {}", DefinitionLookupStatus::Resolved),
        (
            "include!(\"generated.rs\");",
            DefinitionLookupStatus::Incomplete,
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"route_inventory\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/provider.rs", provider)
            .file("src/hidden.rs", "unknown_macro!();")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("src/lib.rs");
        for overlay in [false, true] {
            let selected_source = if overlay {
                format!("// overlay\n{source}")
            } else {
                source.to_owned()
            };
            let analyzer = if overlay {
                let project = Arc::new(OverlayProject::new(fixture.project_dyn()));
                assert!(project.set(file.abs_path(), selected_source.clone()));
                disk.clone_with_project(Arc::new(project.snapshot()) as Arc<dyn Project>)
            } else {
                disk.clone_with_project(fixture.project_dyn())
            };
            let _declarations = analyzer.declarations(&file);
            let site = reference_site(&selected_source, "Target");
            let tree = rust_tree(&selected_source);
            let result =
                complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
                    analyzer: &analyzer,
                    file: &file,
                    source: &selected_source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                }));
            assert_eq!(
                result.status, expected_status,
                "provider={provider:?}, overlay={overlay}, result={result:#?}"
            );
        }
    }
}

#[test]
fn native_definition_uses_dirty_overlay_source_and_exact_reference_range() {
    let disk_source = concat!(
        "pub fn disk_target() -> usize { 1 }\n",
        "pub fn caller() -> usize { disk_target() }\n",
    );
    let overlay_source = concat!(
        "pub fn overlay_target() -> usize { 2 }\n",
        "pub fn caller() -> usize { overlay_target() }\n",
    );
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"native_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", disk_source)
        .build();
    let disk = RustAnalyzer::new(fixture.project_dyn());
    let file = fixture.file("src/lib.rs");
    let overlay = Arc::new(OverlayProject::new(fixture.project_dyn()));
    assert!(overlay.set(file.abs_path(), overlay_source.to_owned()));
    let analyzer = disk.clone_with_project(Arc::new(overlay.snapshot()) as Arc<dyn Project>);
    let site = reference_site(overlay_source, "overlay_target");
    let tree = rust_tree(overlay_source);
    // The first call answers. A dirty buffer's facts exist once its file state
    // is fetched, and the selected overlay inputs fetch it, so nothing has to
    // hydrate the overlay by another route first.
    let unprepared = complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: overlay_source,
        tree: Some(&tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    }));
    assert_eq!(
        unprepared.status,
        DefinitionLookupStatus::Resolved,
        "{unprepared:#?}"
    );
    assert_eq!(unprepared.definitions.len(), 1, "{unprepared:#?}");
    assert_eq!(unprepared.definitions[0].short_name(), "overlay_target");
    assert!(
        analyzer
            .declarations(&file)
            .iter()
            .any(|unit| unit.short_name() == "overlay_target")
    );
    let result = resolve_rust_definition_bounded(BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source: overlay_source,
        tree: Some(&tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    });
    let outcome = complete_definition(result);
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1);
    assert_eq!(outcome.definitions[0].short_name(), "overlay_target");
    assert_eq!(
        outcome.definitions[0].source().rel_path(),
        Path::new("src/lib.rs")
    );
    let reference = outcome.reference.expect("native overlay retains reference");
    assert_eq!(reference.path, "src/lib.rs");
    assert_eq!(reference.focus_start_byte, site.focus_start_byte);
    assert_eq!(reference.focus_end_byte, site.focus_end_byte);
}

/// An explicit type argument decides a generic return (`generic::<usize>()`
/// is a `usize`), and so does the type a `let` annotation expects of its call
/// initializer (`let value: usize = generic();`). A call with neither stays
/// incomplete.
#[test]
fn native_type_follows_a_type_argument_or_expected_type_into_a_generic_return() {
    for (call, expected) in [
        ("    generic::<usize>();\n", Some("usize")),
        ("    let value: usize = generic();\n", Some("usize")),
        ("    let value = generic();\n", None),
    ] {
        let source =
            format!("pub fn generic<T>() -> T {{ panic!() }}\npub fn caller() {{\n{call}}}\n");
        let outcome = complete_type(run_type(
            &source,
            "generic",
            ReceiverAnalysisBudget::default(),
            None,
        ));
        match expected {
            Some(fqn) => {
                assert_eq!(
                    outcome.status,
                    TypeLookupStatus::Resolved,
                    "{call}: {outcome:#?}"
                );
                assert_eq!(outcome.types.len(), 1, "{call}: {outcome:#?}");
                assert_eq!(outcome.types[0].fqn, fqn, "{call}: {outcome:#?}");
            }
            None => {
                assert_eq!(
                    outcome.status,
                    TypeLookupStatus::Incomplete,
                    "{call}: {outcome:#?}"
                );
                assert!(outcome.types.is_empty(), "{call}: {outcome:#?}");
            }
        }
    }
}

#[test]
#[hardwon(
    "e55decb2727b: unresolved private import gaps hid navigable Rust super and self module anchors"
)]
fn native_definition_import_anchor_names_its_module() {
    for import in [
        "use super::ITEM;",
        "use super::{ITEM};",
        "use super::ITEM as ALIAS;",
        "use super::*;",
    ] {
        let source =
            format!("mod parent {{ pub const ITEM: u32 = 1; mod child {{ {import} }} }}\n");
        let site = reference_site(&source, "super");
        let outcome = complete_definition(run_definition_at_site(
            &source,
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ));
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{import}: {outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
        assert_eq!(
            outcome.definitions[0].identifier(),
            "parent",
            "{outcome:#?}"
        );
    }
    let source = "mod parent { pub const ITEM: u32 = 1; use self::ITEM as ALIAS; }\n";
    let site = reference_site(source, "self");
    let outcome = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    assert_eq!(
        outcome.definitions[0].identifier(),
        "parent",
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "ff03d3df8d2a: a child glob reported false absence through an uncertain private parent import"
)]
fn native_definition_glob_preserves_authored_names_and_fields() {
    // Attributes preserve imported authored names and written fields through
    // both private parent imports and child globs.
    for attributes in ["", "#[cfg(test)]"] {
        for import in ["use super::*;", "use crate::cli::CliArgs;"] {
            let source = format!(
                "pub mod cli {{ #[unknown_attribute] pub struct CliArgs {{ pub command: u32 }} }}\n\
                 use crate::cli::CliArgs;\n\
                 {attributes} mod tests {{ {import} fn caller() {{ let _ = CliArgs {{ command: 1 }}; }} }}\n"
            );
            for spelling in ["CliArgs", "command"] {
                let site = reference_site(&source, spelling);
                let outcome = complete_definition(run_definition_at_site(
                    &source,
                    &site,
                    ReceiverAnalysisBudget::default(),
                    None,
                ));
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::Resolved,
                    "{attributes} {import} {spelling}: {outcome:#?}"
                );
                assert!(
                    outcome
                        .definitions
                        .iter()
                        .any(|definition| definition.identifier() == spelling),
                    "{attributes} {import} {spelling}: the uncertain binding retains its authored source candidate: {outcome:#?}"
                );
                assert!(outcome.diagnostics.is_empty(), "{outcome:#?}");
            }
        }
    }
}

#[test]
#[hardwon("51f82df1a892: a nominal alias Self route selected the wrapped payload as its owner")]
fn native_definition_self_alias_does_not_select_wrapper_payload() {
    for (target, expected) in [
        ("Option<Item>", None),
        ("Box<Item>", None),
        ("std::sync::Arc<Item>", None),
        ("Item", Some("Item")),
        ("Wrapper<Item>", Some("Wrapper")),
    ] {
        for alias_path in ["Alias", "owners::Alias"] {
            let source = format!(
                "pub struct Item;\npub struct Wrapper<T> {{ inner: T }}\n\
             mod owners {{ use super::*; pub type Alias = {target}; }}\n\
             use owners::Alias;\npub type Chained = {alias_path};\n\
             pub trait Make {{ fn make() -> Self; }}\n\
             impl Make for Chained {{ fn make() -> Self {{ loop {{}} }} }}\n"
            );
            let tree = rust_tree(&source);
            let site = return_type_self_site(&source, &tree, "make");
            let definition = complete_definition(run_definition_at_site(
                &source,
                &site,
                ReceiverAnalysisBudget::default(),
                None,
            ));
            if let Some(expected) = expected {
                assert_eq!(definition.definitions.len(), 1, "{definition:#?}");
                assert_eq!(
                    definition.definitions[0].identifier(),
                    expected,
                    "{definition:#?}"
                );
            } else {
                assert!(
                    definition.definitions.is_empty(),
                    "Self denotes {target}, not its payload: {definition:#?}"
                );
                assert!(
                    matches!(
                        definition.status,
                        DefinitionLookupStatus::Incomplete
                            | DefinitionLookupStatus::UnresolvableImportBoundary
                    ),
                    "unindexed nominal owner must preserve its boundary: {definition:#?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("51f82df1a892: an aliased impl member leaked onto the wrapped payload type")]
fn native_definition_alias_impl_does_not_attach_members_to_payload() {
    let source = concat!(
        "pub struct Item;\n",
        "pub type Alias = Box<Item>;\n",
        "pub trait Make { fn make() -> Self; }\n",
        "impl Make for Alias { fn make() -> Self { loop {} } }\n",
        "fn caller() { let _ = Item::make(); }\n",
    );
    let site = reference_site(source, "make");
    let definition = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert!(definition.definitions.is_empty(), "{definition:#?}");
}

#[test]
#[hardwon(
    "04e5b1753605: alias receiver lookup confused nominal Self ownership with dereferenced fields"
)]
fn native_definition_alias_self_receiver_keeps_deref_payload() {
    let source = concat!(
        "pub struct Item { pub field: u32 }\n",
        "pub type Alias = Box<Item>;\n",
        "pub trait Read { fn read(&self) -> u32; }\n",
        "impl Read for Alias { fn read(&self) -> u32 { self.field } }\n",
    );
    let site = reference_site(source, "field");
    let definition = complete_definition(run_definition_at_site(
        source,
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(definition.definitions.len(), 1, "{definition:#?}");
    assert_eq!(definition.definitions[0].identifier(), "field");
}

#[test]
#[hardwon(
    "4a6e672b7308: transfer-owned Self occurrences lost their nominal type reference observation"
)]
fn native_definition_observes_transferred_self_type_frontier() {
    let source = concat!(
        "pub struct Service;\n",
        "impl Service {\n",
        "    fn new() -> Self { Service }\n",
        "    fn make() -> Self { Self::new() }\n",
        "}\n",
    );
    let tree = rust_tree(source);
    let bare_self = return_type_self_site(source, &tree, "make");
    let definition = complete_definition(run_definition_at_site(
        source,
        &bare_self,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        definition.status,
        DefinitionLookupStatus::Resolved,
        "{definition:#?}"
    );
    assert_eq!(definition.definitions.len(), 1, "{definition:#?}");
    assert_eq!(definition.definitions[0].identifier(), "Service");
    assert!(definition.diagnostics.is_empty(), "{definition:#?}");
    assert!(definition.lexical_definition.is_none(), "{definition:#?}");

    // The nominal route through the same occurrence still answers: `Self::new()`
    // resolves the associated item through the enclosing owner, whose declared
    // type identity the impl header carries. A locator names one reference by
    // its exact range, and `Self::new` spans two of them, so name the terminal.
    let terminal_start = source
        .rfind("Self::new")
        .expect("the fixture calls Self::new")
        + "Self::".len();
    let terminal = reference_site_from_range(source, terminal_start, terminal_start + "new".len());
    let call = complete_definition(run_definition_at_site(
        source,
        &terminal,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(call.status, DefinitionLookupStatus::Resolved, "{call:#?}");
    assert_eq!(call.definitions.len(), 1, "{call:#?}");
    assert_eq!(call.definitions[0].terminal_name(), "new", "{call:#?}");
    assert_eq!(call.definitions[0].short_name(), "Service.new", "{call:#?}");
}

#[test]
#[hardwon(
    "43d634c88f4e: clicking a Rust parameter binder returned a missing reference instead of itself"
)]
fn native_definition_click_on_rust_parameter_declaration_answers_itself() {
    const SOURCE: &str = concat!(
        "pub fn render(width: usize) -> usize {\n",
        "    width\n",
        "}\n",
    );
    let (fixture, mut disk) = rust_source_project(SOURCE);
    let file = fixture.file("src/lib.rs");
    assert!(!disk.declarations(&file).is_empty());
    disk.inner.clear_retained_file_states_for_test();
    assert!(
        disk.inner
            .fetch_file_state(&file)
            .unwrap()
            .resolution_facts
            .is_empty()
    );
    let overlay_source = SOURCE.replace("usize", "u32");
    let overlay = Arc::new(OverlayProject::new(fixture.project_dyn()));
    assert!(overlay.set(file.abs_path(), overlay_source.clone()));
    let dirty = disk.clone_with_project(Arc::new(overlay.snapshot()) as Arc<dyn Project>);
    assert!(!dirty.declarations(&file).is_empty());

    for (analyzer, source) in [(&disk, SOURCE), (&dirty, overlay_source.as_str())] {
        let declaration_start = source.find("width").expect("parameter declaration");
        let declaration_end = declaration_start + "width".len();
        let site = reference_site_from_range(source, declaration_start, declaration_end);
        let tree = rust_tree(source);
        let outcome = complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
            analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: None,
        }));
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:#?}"
        );
        assert!(
            outcome.reference.is_none(),
            "a declaration click answers the declaration itself: {outcome:#?}"
        );
        let definition = outcome.lexical_definition.as_ref().unwrap_or_else(|| {
            panic!("clicking a parameter declaration answers the declaration: {outcome:#?}")
        });
        assert_eq!(definition.identifier, "width");
        assert_eq!(definition.kind, DeclarationKind::Parameter);
        assert_eq!(definition.name_range.start_byte, declaration_start);
        assert_eq!(definition.name_range.end_byte, declaration_end);
        assert!(
            definition.declaration_range.start_byte <= declaration_start
                && definition.declaration_range.end_byte >= declaration_end,
            "the declaration occurrence covers its identifier token: {definition:#?}"
        );
    }
}

#[hardwon("1917dc0a0854: selected cfg activation was lost across macro fragments")]
#[test]
fn native_cfg_macro_fragments_keep_selected_activation() {
    for (predicate, expected) in [
        ("test", DefinitionLookupStatus::Resolved),
        ("not(test)", DefinitionLookupStatus::NoDefinition),
        ("custom_cfg", DefinitionLookupStatus::Incomplete),
    ] {
        for source in [
            format!(
                "struct Item; macro_rules! take {{ ($t:ty) => {{}}; }} #[cfg({predicate})] fn caller() {{ take!(Item); }}"
            ),
            format!(
                "fn target() {{}} #[cfg({predicate})] macro_rules! take {{ () => {{ crate::target(); }}; }}"
            ),
        ] {
            let (fixture, analyzer) = rust_source_project(&source);
            let file = fixture.file("src/lib.rs");
            let _declarations = analyzer.declarations(&file);
            let tree = rust_tree(&source);
            let spelling = if source.starts_with("struct") {
                "Item"
            } else {
                "target"
            };
            let site = reference_site(&source, spelling);
            let outcome =
                complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
                    analyzer: &analyzer,
                    file: &file,
                    source: &source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                }));
            let expected = if predicate == "custom_cfg" {
                DefinitionLookupStatus::Resolved
            } else {
                expected
            };
            assert_eq!(outcome.status, expected, "{source}: {outcome:#?}");
            assert_eq!(
                outcome.definitions.len(),
                usize::from(expected == DefinitionLookupStatus::Resolved),
                "{source}: {outcome:#?}"
            );
            if predicate == "custom_cfg" {
                assert!(
                    outcome
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
                    "{source}: {outcome:#?}"
                );
            }
        }
    }
}

#[hardwon("754457cd8054: a refuted local binder hid the active outer Rust item")]
#[test]
fn native_cfg_refuted_shadow_does_not_hide_an_active_outer_binding() {
    let source = "pub fn selected() {}\npub fn caller() { #[cfg(not(test))] fn selected() {} selected(); }\n";
    let outcome = complete_definition(run_definition(
        source,
        "selected",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    assert!(
        outcome.lexical_definition.is_none(),
        "the refuted local binder cannot shadow the module item: {outcome:#?}"
    );
}

#[test]
#[hardwon("#3773: an unknown local activation remains incomplete")]
fn native_cfg_unknown_local_activation_keeps_answer_incomplete() {
    let source = "pub fn selected() {}\npub fn caller() { #[cfg(custom_cfg)] fn selected() {} selected(); }\n";
    let outcome = complete_definition(run_definition(
        source,
        "selected",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding"),
        "unknown activation is not discharged: {outcome:#?}"
    );
}

#[test]
fn native_cfg_complementary_declarations_select_only_the_active_item() {
    let source = "#[cfg(test)] pub fn selected() {}\n#[cfg(not(test))] pub fn selected() {}\npub fn caller() { selected(); }\n";
    let outcome = complete_definition(run_definition(
        source,
        "selected",
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
}

#[test]
fn native_cfg_type_queries_withhold_refuted_and_resolve_conditional_bodies() {
    for (predicate, expected) in [
        ("not(test)", TypeLookupStatus::NoType),
        ("custom_cfg", TypeLookupStatus::Resolved),
    ] {
        let source = format!("#[cfg({predicate})] fn caller() {{ let value: u32 = 1; value; }}");
        let outcome = complete_type(run_type(
            &source,
            "value",
            ReceiverAnalysisBudget::default(),
            None,
        ));
        assert_eq!(outcome.status, expected, "{outcome:#?}");
        if predicate == "custom_cfg" {
            assert_eq!(outcome.types.len(), 1, "{outcome:#?}");
            assert!(
                outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "conditional_cfg"),
                "{outcome:#?}"
            );
        } else {
            assert!(outcome.types.is_empty(), "{outcome:#?}");
        }
    }
}

#[hardwon("695a400f1854: tuple-variant constructor ranges failed exact receiver type lookup")]
#[test]
#[ignore = "finds real bug: nonempty tuple constructor call retains UnsupportedCallApplicability because argument slots are omitted. Owner: RustResolutionBuilder::lower_call_reference_result"]
fn native_enum_tuple_receiver_expression_range_has_exact_type() {
    assert_enum_receiver_expression_type("State::Tuple(1)");
}

/// A module whose item inventory is open does not prove a missing name
/// absent, in either path form: an invocation of a macro the workspace does
/// not define may declare `missing`, so the module route reports the
/// structured macro evidence instead of an actionable route dead end.
#[hardwon("1daf8988132d: an undecided item macro made a missing module name look absent")]
#[test]
fn a_module_with_an_undecided_item_macro_does_not_prove_a_missing_name_absent() {
    let source = "pub mod m {\n    unknown_items! { pub fn generated() {} }\n    pub fn present() {}\n}\npub fn caller() {\n    m::present();\n    m::missing();\n    crate::m::missing();\n}\n";
    // The declared item still answers, with the inventory's uncertainty.
    let present = definition_at_name(source, "m::present()", "present");
    assert_eq!(present.definitions.len(), 1, "{present:#?}");
    for marker in ["    m::missing()", "crate::m::missing()"] {
        let outcome = definition_at_name(source, marker, "missing");
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{marker}: {outcome:#?}"
        );
        assert!(outcome.definitions.is_empty(), "{marker}: {outcome:#?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "UnsupportedMacroGeneratedModule"),
            "{marker}: the open inventory names its reason: {outcome:#?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
            "{marker}: the structured boundary replaces the generic route gap: {outcome:#?}"
        );
    }
}

/// Source authority for a macro does not decide its expansion. Both a
/// generated inline module and an open module inventory keep binding partial.
#[hardwon(
    "#4676: a selected source macro's undecided expansion is an open local binding, not an import boundary"
)]
#[test]
fn a_source_defined_item_macro_keeps_its_local_binding_incomplete() {
    for (source, marker, name) in [
        (
            "macro_rules! helpers { ($t:ty) => { pub fn helper(_: $t) {} }; }\npub mod m { helpers!(u8); }\npub fn caller() { m::missing(); }\n",
            "m::missing()",
            "missing",
        ),
        (
            "macro_rules! allowed { ($($item:item)*) => { $( #[allow(dead_code)] $item )* }; }\nallowed! { pub mod w { pub fn h() {} } }\npub fn caller() { crate::w::h(); }\n",
            "crate::w::h()",
            "h",
        ),
    ] {
        let outcome = definition_at_name(source, marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{marker}: {outcome:#?}"
        );
        assert!(outcome.definitions.is_empty(), "{marker}: {outcome:#?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.kind == "UnsupportedMacroGeneratedModule" }),
            "{marker}: the undecided inventory keeps its evidence: {outcome:#?}"
        );
        assert!(
            outcome.diagnostics.iter().all(|diagnostic| {
                diagnostic.kind != brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_UNSUPPORTED_GENERATED_SURFACE_BOUNDARY_DIAGNOSTIC_KIND
            }),
            "{marker}: local uncertainty must not claim an import boundary: {outcome:#?}"
        );
    }
}

/// An import into a module whose route is gated by an undecided item macro
/// keeps the invocation boundary and does not invent an engine route gap.
#[hardwon("#4460: a macro-gated workspace module was reported as an unplaced crate route")]
#[test]
fn a_macro_gated_import_route_is_an_explicit_boundary() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("app/src/lib.rs", "pub mod client;\n"),
            (
                "app/src/client/mod.rs",
                "cfg_feature! { pub mod dispatch; }\npub mod conn { pub mod http1; }\n",
            ),
            (
                "app/src/client/conn/http1.rs",
                "use super::super::dispatch;\npub fn caller() { let _ = dispatch::Sender::new(); }\n",
            ),
        ],
        "app/src/client/conn/http1.rs",
        "dispatch::Sender::new()",
        "new",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.kind == "UnsupportedMacroGeneratedModule" }),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

/// A file inside a module selected by an unexpanded item macro keeps the
/// structured macro boundary when its enclosing route is not mounted.
#[hardwon("#4460: an unmounted descendant of a macro-gated module got a generic route gap")]
#[test]
fn an_unmounted_macro_gated_module_file_is_an_explicit_boundary() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("app/src/lib.rs", "pub mod client;\n"),
            (
                "app/src/client/mod.rs",
                "cfg_feature! { #![any(feature = \"http1\")] pub mod conn; pub(super) mod dispatch; }\n",
            ),
            ("app/src/client/conn/mod.rs", "pub mod http1;\n"),
            (
                "app/src/client/conn/http1.rs",
                "pub fn caller() { let _ = super::super::dispatch::Sender::new(); }\n",
            ),
        ],
        "app/src/client/conn/http1.rs",
        "dispatch::Sender::new()",
        "new",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "UnsupportedMacroGeneratedModule"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "#4460: a module excluded by the selected Cargo feature was reported as an unplaced crate route"
)]
fn an_inactive_cfg_module_file_is_an_explicit_boundary() {
    // Members activate every declared feature (#12164), so enterprise stays undeclared.
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\ndefault = []\n",
            ),
            (
                "app/src/lib.rs",
                "#[cfg(feature = \"enterprise\")] mod enterprise;\npub mod network { pub enum ImportState { Finished } }\n",
            ),
            (
                "app/src/enterprise.rs",
                "use crate::network::ImportState;\npub fn caller() { let _ = ImportState::Finished; }\n",
            ),
        ],
        "app/src/enterprise.rs",
        "ImportState::Finished",
        "Finished",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "InactiveCfgPlacement"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

/// A file whose only placement is under an inactive `cfg` is not compiled in
/// the selected configuration, so a crate-rooted path out of it cannot be a
/// proved absence, and cannot be proved bound either.
#[test]
#[hardwon("#11405: a crate-rooted lookup in an inactive-cfg file answered NoDefinition")]
fn a_crate_rooted_lookup_in_an_inactive_cfg_file_is_an_explicit_boundary() {
    for (lib, inactive, needle, selection) in [
        (
            "#[cfg(any())] mod inactive;\n",
            "fn caller() { crate::missing(); }\n",
            "crate::missing()",
            "missing",
        ),
        (
            "#[cfg(any())] mod inactive;\n",
            "fn caller() { self::missing(); }\n",
            "self::missing()",
            "missing",
        ),
        (
            "#[cfg(any())] mod inactive;\n",
            "fn caller() { super::missing(); }\n",
            "super::missing()",
            "missing",
        ),
        (
            "#[cfg(any())] mod inactive;\npub fn present() {}\n",
            "fn caller() { crate::present(); }\n",
            "crate::present()",
            "present",
        ),
        (
            "#[cfg(any())] mod inactive;\n",
            "fn caller() { Unknown::missing(); }\n",
            "Unknown::missing()",
            "missing",
        ),
    ] {
        let outcome = definition_in_workspace(
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("src/lib.rs", lib),
                ("src/inactive.rs", inactive),
            ],
            "src/inactive.rs",
            needle,
            selection,
        );
        assert_ne!(
            outcome.status,
            DefinitionLookupStatus::NoDefinition,
            "{needle}: {outcome:#?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "InactiveCfgPlacement"),
            "{needle}: {outcome:#?}"
        );
    }
}

#[test]
#[hardwon("#4460: an inactive cfg kept a cxx bridge source candidate incomplete")]
fn a_generated_surface_in_an_inactive_module_preserves_its_authored_binding() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\ndefault = []\nenabled = []\n",
            ),
            (
                "app/src/lib.rs",
                "#[cfg(feature = \"enabled\")] mod bridge_module;\n",
            ),
            (
                "app/src/bridge_module.rs",
                "#[cxx::bridge(namespace = \"example\")] mod ffi { pub struct OperatorPtr { raw: *const u8 } }\npub fn use_it() { let _: Option<ffi::OperatorPtr> = None; }\n",
            ),
        ],
        "app/src/bridge_module.rs",
        "ffi::OperatorPtr",
        "ffi",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "ffi"),
        "the authored module stays available as source evidence: {outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "incomplete_binding"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

/// The census's unnamed Incomplete reason on tract and Bifrost (10,254 and
/// 26,120 sites): a qualified path whose prefix resolved, but to nothing the
/// selected crates place a continuation under (`Box`, `Arc`, a primitive, an
/// item declared inside a function body), and not to a dependency outside the
/// workspace. The route stops at its prefix, and the reply names that dead end
/// with its evidence instead of a bare `unsupported_semantic` number.
#[test]
fn a_route_through_an_unplaced_prefix_names_its_dead_end() {
    let source = "pub fn made() {\n    struct L;\n    L::y();\n}\n";
    let result = definition_at_name(source, "L::y()", "y");
    let named = result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "UnplacedRoutePrefix")
        .map(|diagnostic| serde_json::from_str::<serde_json::Value>(&diagnostic.message).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        result.status,
        DefinitionLookupStatus::Incomplete,
        "{result:#?}"
    );
    assert_eq!(named.len(), 1, "{result:#?}");
    let evidence = &named[0]["evidence"][0];
    assert_eq!(evidence["reason"], "UnplacedRoutePrefix");
    assert_eq!(evidence["rel_path"], "src/lib.rs");
    assert_eq!(evidence["prefix"], "L");
    assert_eq!(evidence["demand"], "y");
    assert_eq!(evidence["namespace"], "value");
}

/// The classes of an unplaced route prefix that one file can reach. In one
/// file a primitive, the standard library and an undeclared crate never reach
/// the dead end: the route-head guard already answers them as the
/// unindexed-import boundary, which is pinned beside them. `Self` and a
/// generic parameter no longer reach it either; see
/// `a_self_path_resolves_through_the_enclosing_impl_or_trait` and
/// `a_type_parameter_member_resolves_through_its_bounds`.
#[test]
fn an_unplaced_route_prefix_reports_its_class() {
    for (source, spelling, class) in [
        (
            "pub fn made() {\n    struct L;\n    L::y();\n}\n",
            "y",
            Some("other"),
        ),
        ("pub fn low() -> i64 { i64::MIN }\n", "MIN", None),
        (
            "pub fn swap(a: &mut u8, b: &mut u8) { std::mem::swap(a, b) }\n",
            "swap",
            None,
        ),
        (
            "pub fn matches() { let _ = clap::ArgMatches::default(); }\n",
            "ArgMatches",
            None,
        ),
    ] {
        let result = complete_definition(run_definition(
            source,
            spelling,
            ReceiverAnalysisBudget::default(),
            None,
        ));
        let classes = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.kind == "UnplacedRoutePrefix")
            .map(|diagnostic| {
                serde_json::from_str::<serde_json::Value>(&diagnostic.message).unwrap()["evidence"]
                    [0]["prefix_class"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<Vec<_>>();
        match class {
            Some(class) => {
                assert_eq!(
                    result.status,
                    DefinitionLookupStatus::Incomplete,
                    "{source}"
                );
                assert_eq!(classes, [class], "{source}: {result:#?}");
            }
            None => {
                assert_eq!(
                    result.status,
                    DefinitionLookupStatus::UnresolvableImportBoundary,
                    "{source}: {result:#?}"
                );
                assert!(classes.is_empty(), "{source}: {result:#?}");
            }
        }
    }
}

/// A qualified path whose prefix a glob binds resolves through the glob, in
/// another file of the crate and through a dependency's prelude, and a crate
/// re-exported under another name is the external boundary. A glob that
/// reaches `pub use std::sync::Arc;` is the std boundary even when another
/// glob of the same module targets a module whose inventory is open: the name
/// was found, the way a found declaration is. tract's `core/src/model/fact.rs`
/// writes `Arc::new` under `use crate::internal::*;`, whose `internal` globs
/// both `crate::prelude` (with the `Arc` import) and modules with undecided
/// item macros. A name only the open module could supply stays incomplete,
/// and the route's dead end says the prefix sits behind an open inventory.
#[test]
fn a_glob_bound_route_prefix_resolves_through_the_glob() {
    let app = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    let app_with_data = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ndata = { path = \"../data\" }\nndarray = \"0.15\"\n";
    let data = "[package]\nname = \"data\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    let data_prelude = "pub mod prelude { pub use crate::datum::DatumType; }\npub mod datum { pub enum DatumType { F32, F16 } }\n";
    let data_open = "macro_rules! mk { () => { pub struct Made; } }\npub mod internal { mk!(); pub struct Tensor; }\n";
    let app_open_glob = "pub mod prelude { pub use std::sync::Arc; }\npub mod internal { pub use crate::prelude::*; pub use data::internal::*; }\npub mod user;\n";
    let resolved = |outcome: DefinitionLookupOutcome| {
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:#?}"
        );
        outcome
            .definitions
            .iter()
            .map(CodeUnit::fq_name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        resolved(definition_in_workspace(
            &[
                ("Cargo.toml", app),
                ("src/lib.rs", "pub mod semantic;\npub mod user;\n"),
                (
                    "src/semantic.rs",
                    "pub enum Cap { A, B }\nimpl Cap { pub fn make() -> Cap { Cap::A } }\n"
                ),
                (
                    "src/user.rs",
                    "use crate::semantic::*;\npub fn f() -> Cap { let v = Cap::make(); v }\n"
                ),
            ],
            "src/user.rs",
            "let v = Cap::make",
            "make",
        )),
        ["app.semantic.Cap.make"]
    );
    for root in [
        "use data::prelude::*;\npub mod arm;\n",
        "pub mod internal { pub use data::prelude::*; }\nuse internal::*;\npub mod arm;\n",
    ] {
        assert_eq!(
            resolved(definition_in_workspace(
                &[
                    ("app/Cargo.toml", app_with_data),
                    ("data/Cargo.toml", data),
                    ("data/src/lib.rs", data_prelude),
                    ("app/src/lib.rs", root),
                    (
                        "app/src/arm.rs",
                        "use crate::DatumType;\npub fn f() -> DatumType { let v = DatumType::F32; v }\n"
                    ),
                ],
                "app/src/arm.rs",
                "let v = DatumType::F32",
                "F32",
            )),
            ["data.datum.DatumType.F32"],
            "{root}"
        );
    }
    for (lib, user, marker, name) in [
        (
            "pub mod internal { pub use ndarray as tract_ndarray; }\npub mod user;\n",
            "use crate::internal::*;\npub fn f() { let v = tract_ndarray::arr1(&[1]); }\n",
            "let v = tract_ndarray::arr1",
            "arr1",
        ),
        (
            app_open_glob,
            "use crate::internal::*;\npub fn f(a: Arc<u8>) -> Arc<u8> { let v = Arc::clone(&a); v }\n",
            "let v = Arc::clone",
            "clone",
        ),
        (
            app_open_glob,
            "use crate::internal::*;\npub fn f(a: Arc<u8>) { let v: Arc<u8> = a; }\n",
            "let v: Arc",
            "Arc",
        ),
    ] {
        let outcome = definition_in_workspace(
            &[
                ("app/Cargo.toml", app_with_data),
                ("data/Cargo.toml", data),
                ("data/src/lib.rs", data_open),
                ("app/src/lib.rs", lib),
                ("app/src/user.rs", user),
            ],
            "app/src/user.rs",
            marker,
            name,
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::UnresolvableImportBoundary,
            "{marker}: {outcome:#?}"
        );
    }
    let outcome = definition_in_workspace(
        &[
            ("app/Cargo.toml", app_with_data),
            ("data/Cargo.toml", data),
            ("data/src/lib.rs", data_open),
            ("app/src/lib.rs", app_open_glob),
            (
                "app/src/user.rs",
                "use crate::internal::*;\npub fn f() { let v = Made::default(); }\n",
            ),
        ],
        "app/src/user.rs",
        "let v = Made::default",
        "default",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    let kinds = outcome
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.kind.as_str())
        .collect::<Vec<_>>();
    assert!(
        kinds.contains(&"UnsupportedMacroGeneratedModule"),
        "{outcome:#?}"
    );
    let route_gaps = outcome
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "UnplacedRoutePrefix")
        .collect::<Vec<_>>();
    assert!(route_gaps.is_empty(), "{outcome:#?}");
}

/// `#[serde(..)]` is an inert helper of serde's derives, and the producer
/// proves that only from the item's own file (`rust_item_has_serde_derive`:
/// `#[derive(serde::Serialize)]` or a `use serde::Serialize` in the item's
/// scope). bifrost-rql's `search/results.rs` derives `Serialize` imported
/// through `use super::*;`, so the producer treats the helper as a possibly
/// item-transforming attribute macro, withholds the enum's binders, and
/// `CodeQueryResultValue::FlowEndpoint` in the same file cannot place its
/// prefix. Whether the bare `serde` name is an attribute macro is a crate-row
/// question; the persisted helper-name list leaves only this item's binder
/// open until the stage proves macro absence.
#[test]
#[hardwon("3bfcb9e3d4a4: a serde helper through a parent glob left its same-file enum unplaced")]
fn a_serde_helper_on_a_glob_imported_derive_is_inert() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nserde = \"1\"\n",
            ),
            ("src/lib.rs", "mod results;\nuse serde::Serialize;\n"),
            (
                "src/results.rs",
                "use super::*;\npub struct Item { value: Value }\npub fn f(item: &mut Item) {\n    if let Value::Flow { value } = &mut item.value {\n        let _ = value;\n    }\n}\n#[derive(Debug, Serialize)]\n#[serde(tag = \"result_type\")]\npub enum Value {\n    Flow { value: u8 },\n}\n",
            ),
        ],
        "src/results.rs",
        "if let Value::Flow",
        "Flow",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
}

/// A route prefix bound through an import rooted at `crate`, `self` or
/// `super` names a module of this crate, so it never leaves the workspace.
/// When the route finds nothing, the answer is the route's dead end; it used
/// to read the complete absence as a route that left the workspace and claim
/// an unindexed boundary. It is not a decided absence: on the census the
/// crate rows still miss declarations such a walk should find. An open module
/// inventory still answers its reason, and a prefix bound through an external
/// crate is still the boundary.
#[test]
#[hardwon(
    "bfd8542e01ae: crate-rooted missing paths were misreported as external import boundaries"
)]
fn a_crate_anchored_prefix_never_leaves_the_workspace() {
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nanyhow = \"1\"\n";
    let answer = |lib: &str, user: &str| {
        let outcome = definition_in_workspace(
            &[
                ("Cargo.toml", manifest),
                ("src/lib.rs", lib),
                ("src/user.rs", user),
            ],
            "src/user.rs",
            "let v = Local::new",
            "new",
        );
        (
            outcome.status,
            outcome
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.kind.clone())
                .collect::<Vec<_>>(),
        )
    };
    for (lib, user) in [
        (
            "pub mod user;\n",
            "use crate::missing::Local;\npub fn f() { let v = Local::new(); }\n",
        ),
        (
            "pub mod m {}\npub mod user;\n",
            "use crate::m::Local;\npub fn f() { let v = Local::new(); }\n",
        ),
        (
            "pub mod m {}\npub mod user;\n",
            "use super::m::Local;\npub fn f() { let v = Local::new(); }\n",
        ),
    ] {
        let (status, kinds) = answer(lib, user);
        assert_eq!(
            status,
            DefinitionLookupStatus::Incomplete,
            "{user}: {kinds:?}"
        );
        assert!(
            kinds.iter().any(|kind| kind == "UnplacedRoutePrefix"),
            "{user}: {kinds:?}"
        );
        assert!(
            !kinds.iter().any(|kind| kind == "unindexed_import_boundary"),
            "{user}: {kinds:?}"
        );
    }
    // A transforming attribute retains the authored enum as an uncertain
    // source candidate. It must not turn the crate-rooted lookup into an
    // unindexed external boundary; a tool attribute is inert and resolves.
    let (status, kinds) = answer(
        "pub mod m { #[my_attr] pub enum Local { A } }\npub mod user;\n",
        "use crate::m::Local;\npub fn f() { let v = Local::new(); }\n",
    );
    assert_eq!(status, DefinitionLookupStatus::Incomplete, "{kinds:?}");
    assert!(
        kinds.iter().any(|kind| kind == "incomplete_binding"),
        "{kinds:?}"
    );
    assert!(
        !kinds.iter().any(|kind| kind == "unindexed_import_boundary"),
        "{kinds:?}"
    );
    let outcome = definition_in_workspace(
        &[
            ("Cargo.toml", manifest),
            (
                "src/lib.rs",
                "pub mod m { #[rustfmt::skip]\n#[derive(Debug)]\npub enum Local { A }\n}\npub mod user;\n",
            ),
            (
                "src/user.rs",
                "use crate::m::Local;\npub fn f() { let v = Local::A; }\n",
            ),
        ],
        "src/user.rs",
        "let v = Local::A",
        "A",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    let (status, kinds) = answer(
        "pub mod user;\n",
        "use anyhow::Local;\npub fn f() { let v = Local::new(); }\n",
    );
    assert_eq!(
        status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{kinds:?}"
    );
}

#[test]
#[hardwon(
    "#4460: an attribute-withheld item retained incomplete evidence without a false route gap"
)]
fn attribute_generated_declaration_route_preserves_incomplete_source_evidence() {
    let outcome = definition_in_workspace(
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nanyhow = \"1\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod m { #[my_attr] pub enum Local { A } }\npub mod user;\n",
            ),
            (
                "src/user.rs",
                "use crate::m::Local;\npub fn f() { let v = Local::new(); }\n",
            ),
        ],
        "src/user.rs",
        "let v = Local::new",
        "new",
    );
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "unindexed_import_boundary"),
        "{outcome:#?}"
    );
}

/// A generated-surface fact on a same-module type must take precedence over
/// the generic workspace-root classification when an associated path cannot
/// bind that source declaration.
#[hardwon(
    "#4460: an attribute-generated type kept its authored implementation candidate incomplete"
)]
#[test]
fn same_module_attribute_generated_type_route_preserves_its_incomplete_candidate() {
    let source = "#[my_attr]\npub enum Local { A }\nimpl From<u8> for Local { fn from(_: u8) -> Self { Self::A } }\npub fn caller() { let _ = Local::from(1); }\n";
    let outcome = definition_at_name(source, "Local::from(1)", "from");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "from"),
        "the authored implementation remains a candidate: {outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "GeneratedItemSurface"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "incomplete_binding"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#4460: an inline cxx bridge kept its authored type candidate incomplete")]
fn attribute_generated_inline_module_route_preserves_its_authored_binding() {
    let source = "#[cxx::bridge]\nmod ffi { pub struct OperatorPtr { value: u64 } }\npub fn caller(value: ffi::OperatorPtr) { let _ = value; }\n";
    let outcome = definition_at_name(source, "ffi::OperatorPtr", "OperatorPtr");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .definitions
            .iter()
            .any(|definition| definition.terminal_name() == "OperatorPtr"),
        "the authored type remains a candidate: {outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "incomplete_binding"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "#4460: a pin_project-generated projection field remained an actionable incomplete binding"
)]
fn pin_project_generated_projection_field_is_an_explicit_boundary() {
    let source = "pub mod m {\n    pin_project! {\n        #[project = StateProj]\n        pub enum State<F> { Service { #[pin] fut: F } }\n    }\n}\npub fn caller(state: m::State<()>) {\n    match state.project() { m::StateProj::Service { fut: _ } => {} }\n}\n";
    let outcome = definition_at_name(source, "StateProj::Service { fut", "fut");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "UnsupportedMacroGeneratedSurface"),
        "{outcome:#?}"
    );
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
        "{outcome:#?}"
    );
}

/// A helper-looking attribute only stays open while macro lookup can answer
/// its name. The derive's identity is not a macro binding for the helper.
#[test]
#[hardwon("3bfcb9e3d4a4: serde helper names stayed open after macro lookup proved absence")]
fn a_serde_helper_closes_when_its_macro_name_is_absent() {
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nserde = \"1\"\nother = \"1\"\n";
    let results = "pub struct Item { value: Value }\npub fn f(item: &mut Item) {\n    if let Value::Flow { value } = &mut item.value {\n        let _ = value;\n    }\n}\n#[derive(Debug, Serialize)]\n#[serde(tag = \"result_type\")]\npub enum Value {\n    Flow { value: u8 },\n}\n";
    let answer = |lib: &str, header: &str| {
        let results = format!("{header}{results}");
        let outcome = definition_in_workspace(
            &[
                ("Cargo.toml", manifest),
                ("src/lib.rs", lib),
                ("src/results.rs", &results),
            ],
            "src/results.rs",
            "if let Value::Flow",
            "Flow",
        );
        (
            outcome.status,
            outcome
                .definitions
                .iter()
                .map(CodeUnit::fq_name)
                .collect::<Vec<_>>(),
        )
    };
    let resolved = (
        DefinitionLookupStatus::Resolved,
        vec!["app.results.Value.Flow".to_owned()],
    );
    assert_eq!(
        answer(
            "mod results;\nuse serde::Serialize;\n",
            "use crate::Serialize;\n"
        ),
        resolved
    );
    for (lib, header) in [
        ("mod results;\n", "use super::*;\n"),
        ("mod results;\nuse other::Serialize;\n", "use super::*;\n"),
    ] {
        assert_eq!(answer(lib, header), resolved, "{lib}{header}");
    }
}

/// A path to a member of a type parameter resolves through the parameter's
/// bounds, written inline or in a `where` clause, and inside a macro's
/// arguments as well. The crate route used to claim a dead end at the
/// parameter (census class `generic_parameter`, 379 tract and 494 Bifrost
/// sites), which made the answer incomplete even where the bound named the
/// member: the typed member route owns this question, and the crate route has
/// no module to continue through.
#[test]
#[hardwon("60c37e4f565a: Rust type-parameter member lookup dead-ended despite a declaring bound")]
fn a_type_parameter_member_resolves_through_its_bounds() {
    for (source, marker) in [
        (
            "pub trait Zero { fn zero() -> Self; }\npub fn made<T: Zero>() -> T { T::zero() }\n",
            "T::zero()",
        ),
        (
            "pub trait Zero { fn zero() -> Self; }\npub fn made<T>() -> T where T: Zero { T::zero() }\n",
            "T::zero()",
        ),
        (
            "pub trait Zero { fn zero() -> Self; fn ok(&self) -> bool; }\npub fn made<T: Zero>() { assert!(T::zero().ok()); }\n",
            "T::zero()",
        ),
    ] {
        let outcome = definition_at_name(source, marker, "zero");
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{source}: {outcome:#?}"
        );
        assert_eq!(
            outcome
                .definitions
                .iter()
                .map(|definition| definition.fq_name())
                .collect::<Vec<_>>(),
            ["native_points.Zero.zero"],
            "{source}: {outcome:#?}"
        );
    }
    // An associated type of the parameter's bound is a member too.
    let source = "pub trait Items { type Item; }\npub fn take<T: Items>(item: T::Item) {}\n";
    let outcome = definition_at_name(source, "T::Item)", "Item");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
    // A supertrait's associated type or const is reached through the bound
    // trait's supertype rows, inline or in a `where` clause, through more
    // than one supertrait step, and beside a supertrait the index does not
    // hold.
    for (source, marker, name, fq_name) in [
        (
            "pub trait Items { type Item; }\npub trait Sub: Items {}\npub fn take<T: Sub>(item: T::Item) {}\n",
            "T::Item)",
            "Item",
            "native_points.Items.Item",
        ),
        (
            "pub trait Base { const N: u8; }\npub trait Mid: Base {}\npub trait Sub: Mid {}\npub fn n<T>() -> u8 where T: Sub { T::N }\n",
            "T::N",
            "N",
            "native_points.Base.N",
        ),
        (
            "pub trait Base<U> { const N: u8; }\npub trait Sub: Base<u8> + 'static {}\npub fn n<T: Sub>() -> u8 { T::N }\n",
            "T::N",
            "N",
            "native_points.Base.N",
        ),
    ] {
        let outcome = definition_at_name(source, marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{source}: {outcome:#?}"
        );
        assert_eq!(
            outcome
                .definitions
                .iter()
                .map(|definition| definition.fq_name())
                .collect::<Vec<_>>(),
            [fq_name],
            "{source}: {outcome:#?}"
        );
    }
    // A supertrait the index does not hold (`Clone`) could declare the same
    // name, so the find stays incomplete.
    let source = "pub trait Base { const N: u8; }\npub trait Sub: Clone + Base {}\npub fn n<T: Sub>() -> u8 { T::N }\n";
    let outcome = definition_at_name(source, "T::N", "N");
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Incomplete,
        "{outcome:#?}"
    );
    assert_eq!(
        outcome
            .definitions
            .iter()
            .map(|definition| definition.fq_name())
            .collect::<Vec<_>>(),
        ["native_points.Base.N"],
        "{outcome:#?}"
    );
}

/// When the parameter's bounds do not declare the member, the answer is
/// incomplete and names the parameter, the bounds the index resolved, and the
/// member, never a route dead end: a blanket impl over a bound can still give
/// the parameter the member, so the miss is not an absence.
///
/// A bound the index does not hold (`Default`) is reported as an
/// unresolved bound rather than as a parameter with no bounds.
#[test]
#[hardwon(
    "60c37e4f565a: a missing type-parameter member lacked structured bound evidence and stayed a bare dead end"
)]
fn a_type_parameter_member_no_bound_declares_names_the_parameter_and_its_bounds() {
    for (source, marker, name, bounds, unresolved) in [
        (
            "pub trait Zero { fn zero() -> Self; }\npub fn made<T: Zero>() { T::one(); }\n",
            "T::one()",
            "one",
            vec!["native_points.Zero"],
            false,
        ),
        (
            "pub fn made<T>() { T::zero(); }\n",
            "T::zero()",
            "zero",
            vec![],
            false,
        ),
        (
            "pub fn made<T: Default>() -> T { T::default() }\n",
            "T::default()",
            "default",
            vec![],
            true,
        ),
    ] {
        let outcome = definition_at_name(source, marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{source}: {outcome:#?}"
        );
        assert!(outcome.definitions.is_empty(), "{source}: {outcome:#?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
            "{source}: {outcome:#?}"
        );
        let evidence = generic_parameter_member_evidence(&outcome);
        assert_eq!(evidence.len(), 1, "{source}: {outcome:#?}");
        assert_eq!(evidence[0]["reason"], "GenericParameterMember");
        assert_eq!(evidence[0]["rel_path"], "src/lib.rs");
        assert_eq!(evidence[0]["parameter"], "T");
        assert_eq!(evidence[0]["demand"], name);
        assert_eq!(evidence[0]["namespace"], "value");
        assert_eq!(evidence[0]["bounds"], serde_json::json!(bounds), "{source}");
        assert_eq!(evidence[0]["unresolved_bounds"], unresolved, "{source}");
    }
}

/// A `Self::` path resolves through the enclosing impl or trait, written
/// directly or inside a macro's arguments: an inherent impl's own item, a
/// trait impl's item, a trait body's own item, and an impl's associated type.
/// Inside a macro the path used to have no owner at all -- a macro fragment is
/// parsed as a tree of its own, with no impl or trait ancestor -- so it took a
/// scope gap and the crate route claimed a dead end at `Self` (census class
/// `self_qualifier`, 97 tract and 719 Bifrost sites).
#[test]
#[hardwon(
    "804a845324ba: Self paths inside macro fragments lost their enclosing impl or trait owner"
)]
fn a_self_path_resolves_through_the_enclosing_impl_or_trait() {
    for (source, marker, name, fq_name) in [
        (
            "pub struct S;\nimpl S {\n    pub fn ok() -> bool { true }\n    pub fn check() -> bool { Self::ok() }\n}\n",
            "Self::ok()",
            "ok",
            "native_points.S.ok",
        ),
        (
            "pub struct S;\nimpl S {\n    pub fn ok() -> bool { true }\n    pub fn check() { assert!(Self::ok()); }\n}\n",
            "Self::ok()",
            "ok",
            "native_points.S.ok",
        ),
        (
            "pub trait Check { fn ok() -> bool; fn run(); }\npub struct S;\nimpl Check for S {\n    fn ok() -> bool { true }\n    fn run() { assert!(Self::ok()); }\n}\n",
            "Self::ok()",
            "ok",
            "native_points.S.ok",
        ),
        (
            "pub trait Check {\n    fn ok() -> bool;\n    fn run() -> bool { Self::ok() }\n}\n",
            "Self::ok()",
            "ok",
            "native_points.Check.ok",
        ),
        (
            "pub trait Check {\n    fn ok() -> bool;\n    fn run() { assert!(Self::ok()); }\n}\n",
            "Self::ok()",
            "ok",
            "native_points.Check.ok",
        ),
        (
            "pub trait Make { type Out; fn make() -> Self::Out; }\npub struct S;\nimpl Make for S {\n    type Out = u8;\n    fn make() -> Self::Out { 0 }\n}\n",
            "Self::Out {",
            "Out",
            "native_points.S.Out",
        ),
    ] {
        let outcome = definition_at_name(source, marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{source}: {outcome:#?}"
        );
        assert_eq!(
            outcome
                .definitions
                .iter()
                .map(|definition| definition.fq_name())
                .collect::<Vec<_>>(),
            [fq_name],
            "{source}: {outcome:#?}"
        );
    }
    // A blanket impl whose Self is a parameter, and an impl on an
    // unindexed type, still report the structured missing support.
    for (source, marker, name) in [
        (
            "pub trait Dt { fn dt() -> u8; }\npub trait Packing { fn packing() -> u8; }\nimpl<D: Dt> Packing for D {\n    fn packing() -> u8 { Self::dt() }\n}\n",
            "Self::dt()",
            "dt",
        ),
        (
            "pub struct Scaler;\nimpl std::ops::Mul<Scaler> for f32 {\n    type Output = f32;\n    fn mul(self, rhs: Scaler) -> Self::Output { self }\n}\n",
            "Self::Output {",
            "Output",
        ),
    ] {
        let outcome = definition_at_name(source, marker, name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{source}: {outcome:#?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix"),
            "{source}: {outcome:#?}"
        );
    }
}

/// A workspace crate re-exported under a name (`pub use dep::{self as rql}`,
/// `pub use dep as rql;`, `pub use dep;`) is a module a path can walk into:
/// `use crate::rql::Kind`, `crate::rql::Kind::A`, and `rql::Kind::A` in the
/// module that re-exports it all reach the dependency's items. bifrost-lsp's
/// `use crate::rql::{.., CodeQueryResultValue}` over `pub use
/// brokk_bifrost_rql::{self as rql}` is this shape.
#[test]
#[hardwon(
    "f41467a572d7: a workspace crate re-exported under a name was not traversable as a module"
)]
fn a_crate_re_exported_under_a_name_is_walked_into() {
    let app = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ndata = { path = \"../data\" }\n";
    let data = "[package]\nname = \"data\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    for (lib, user, path, marker) in [
        (
            "pub use data::{self as rql};\npub mod user;\n",
            "use crate::rql::{Kind};\npub fn f() { let v = Kind::A; }\n",
            "app/src/user.rs",
            "let v = Kind::A",
        ),
        (
            "pub use data::{self as rql};\npub mod user;\n",
            "pub fn f() { let v = crate::rql::Kind::A; }\n",
            "app/src/user.rs",
            "let v = crate::rql::Kind::A",
        ),
        (
            "pub use data as rql;\npub mod user;\n",
            "use crate::rql::Kind;\npub fn f() { let v = Kind::A; }\n",
            "app/src/user.rs",
            "let v = Kind::A",
        ),
        (
            "pub use data;\npub mod user;\n",
            "use crate::data::Kind;\npub fn f() { let v = Kind::A; }\n",
            "app/src/user.rs",
            "let v = Kind::A",
        ),
        (
            "pub use data::{self as rql};\npub mod user;\npub fn g() { let w = rql::Kind::A; }\n",
            "pub fn f() {}\n",
            "app/src/lib.rs",
            "let w = rql::Kind::A",
        ),
    ] {
        let outcome = definition_in_workspace(
            &[
                ("app/Cargo.toml", app),
                ("data/Cargo.toml", data),
                ("data/src/lib.rs", "pub enum Kind { A }\n"),
                ("app/src/lib.rs", lib),
                ("app/src/user.rs", user),
            ],
            path,
            marker,
            "A",
        );
        assert_eq!(
            (
                outcome.status,
                outcome
                    .definitions
                    .iter()
                    .map(CodeUnit::fq_name)
                    .collect::<Vec<_>>()
            ),
            (
                DefinitionLookupStatus::Resolved,
                vec!["data.Kind.A".to_owned()]
            ),
            "{lib}{user}: {outcome:#?}"
        );
    }
}

/// A `crate::` path can name a private import of the crate root from any
/// module of the crate: rustc resolves `use crate::{LibraryName}` in a child
/// module through the root's private `use crate::kernels::LibraryName;`
/// (tract_metal's shape). `super::` reaches a parent's private import the same
/// way. The derivation used to bind an import only to the target module's
/// exports, so these were unresolved imports, and a `use super::*;` in the
/// importing module's inline `tests` module then saw nothing for the name.
#[test]
#[hardwon(
    "7707bfa5be04: descendants could not resolve a crate path through an ancestor private import"
)]
fn a_crate_path_reaches_a_private_import_of_an_ancestor() {
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    for (lib, child_path, child) in [
        (
            "pub mod kernels { pub enum LibraryName { Ggml } }\nuse crate::kernels::LibraryName;\npub mod ops;\n",
            "src/ops.rs",
            "use crate::{LibraryName};\npub fn f() { let v = LibraryName::Ggml; }\n",
        ),
        (
            "pub mod kernels { pub enum LibraryName { Ggml } }\nuse crate::kernels::LibraryName;\npub mod ops;\n",
            "src/ops.rs",
            "use crate::{LibraryName};\n#[cfg(test)]\nmod tests {\n    use super::*;\n    pub fn f() { let v = LibraryName::Ggml; }\n}\n",
        ),
        (
            "pub mod kernels { pub enum LibraryName { Ggml } }\nuse crate::kernels::LibraryName;\npub mod ops { pub mod deep; }\n",
            "src/ops/deep.rs",
            "use crate::LibraryName;\npub fn f() { let v = LibraryName::Ggml; }\n",
        ),
        (
            "pub mod kernels { pub enum LibraryName { Ggml } }\npub mod ops;\n",
            "src/ops.rs",
            "use crate::kernels::LibraryName as Name;\npub mod deep { use super::Name; pub fn f() { let v = Name::Ggml; } }\n",
        ),
    ] {
        let outcome = definition_in_workspace(
            &[
                ("Cargo.toml", manifest),
                ("src/lib.rs", lib),
                (child_path, child),
            ],
            child_path,
            "::Ggml",
            "Ggml",
        );
        assert_eq!(
            (
                outcome.status,
                outcome
                    .definitions
                    .iter()
                    .map(CodeUnit::fq_name)
                    .collect::<Vec<_>>()
            ),
            (
                DefinitionLookupStatus::Resolved,
                vec!["app.kernels.LibraryName.Ggml".to_owned()]
            ),
            "{lib}{child}: {outcome:#?}"
        );
    }
}

/// An item-position invocation of a macro no visible definition declares
/// (`thread_local! { static CONTEXT: .. }`, bifrost-lsp's server.rs) expands to
/// items the index cannot see. Those items cannot rebind a name the module
/// imports by name or declares. Under #5375 this also applies to an existing
/// glob-imported binding: generated items cannot shadow a found binding.
#[test]
#[hardwon("1a78838913f3: an undecided item macro made unrelated named imports incomplete")]
fn an_unknown_item_macro_leaves_named_imports_exact() {
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    let lib = "pub mod m { pub enum Kind { A } pub enum Other { B } }\npub mod user;\n";
    let answer = |user: &str, marker: &str, name: &str| {
        let outcome = definition_in_workspace(
            &[
                ("Cargo.toml", manifest),
                ("src/lib.rs", lib),
                ("src/user.rs", user),
            ],
            "src/user.rs",
            marker,
            name,
        );
        (
            outcome.status,
            outcome
                .definitions
                .iter()
                .map(CodeUnit::fq_name)
                .collect::<Vec<_>>(),
        )
    };
    let prelude = "use crate::m::Kind;\nuse crate::m::*;\nthread_local! {\n    static CONTEXT: u8 = const { 0 };\n}\n";
    assert_eq!(
        answer(
            &format!("{prelude}pub fn f() {{ let v = Kind::A; }}\n"),
            "let v = Kind::A",
            "A"
        ),
        (
            DefinitionLookupStatus::Resolved,
            vec!["app.m.Kind.A".to_owned()]
        )
    );
    let (status, definitions) = answer(
        &format!("{prelude}pub fn f() {{ let v = Other::B; }}\n"),
        "let v = Other::B",
        "B",
    );
    // #5375: a found glob binding is exact even beside an unknown item macro.
    assert_eq!(status, DefinitionLookupStatus::Resolved);
    assert_eq!(definitions, ["app.m.Other.B"]);
}

/// Resolving the arguments says nothing about declarations the transcriber adds.
#[test]
#[hardwon(
    "305824c68bde: a reference-free macro input incorrectly closed the generated-item inventory"
)]
fn reference_free_macro_input_keeps_its_generated_items_open() {
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    for invocation in ["helpers!(u8);", "helpers!(Local);"] {
        let source = format!(
            "pub struct Local;\nmacro_rules! helpers {{ ($t:ty) => {{ pub fn generated(_: $t) {{}} }}; }}\n{invocation}\npub fn caller() {{ missing(); }}\n"
        );
        let outcome = definition_in_workspace(
            &[("Cargo.toml", manifest), ("src/lib.rs", &source)],
            "src/lib.rs",
            "missing()",
            "missing",
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{invocation}: {outcome:#?}"
        );
    }
}

#[hardwon("158831caa9ff: callable traversal attribution skipped supertrait owner hops")]
#[test]
fn rust_supertrait_callable_trace_records_each_owner_hop() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;
    let source = "pub trait Base { fn base(&self) -> bool; } pub trait Mid: Base {} pub trait Sub: Mid {} pub fn made<T: Sub>(value: T) -> bool { value.base() }";
    let (project, _) = rust_source_project(source);
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let file = project.file("src/lib.rs");
    let start = source.rfind("base").unwrap();
    let (outcome, trace) = resolve_definition_batch_with_trace(
        workspace.analyzer(),
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 4),
        }],
        file,
        Arc::from(source),
        &CancellationToken::new(),
    )
    .pop()
    .unwrap();
    assert_eq!(
        outcome.status,
        DefinitionLookupStatus::Resolved,
        "{outcome:#?}"
    );
    let selected = trace.selected().collect::<Vec<_>>();
    assert_eq!(selected.len(), 1, "{trace:#?}");
    let member = selected[0]
        .member
        .as_ref()
        .expect("selected member attribution");
    assert_eq!(member.hierarchy_depth, 2);
    assert_eq!(
        member
            .route
            .iter()
            .map(|hop| (hop.from.fq_name(), hop.to.fq_name()))
            .collect::<Vec<_>>(),
        [
            (
                "native_points.Sub".to_owned(),
                "native_points.Mid".to_owned()
            ),
            (
                "native_points.Mid".to_owned(),
                "native_points.Base".to_owned()
            )
        ]
    );
}

#[test]
#[hardwon("#5205: unexpanded attribute macros made existing bindings incomplete")]
fn generated_surfaces_preserve_existing_names_and_keep_absence_and_members_open() {
    // An enum variant is an authored binding even though its owner row calls
    // it a constructor. A derive on an unrelated item must not open it.
    let enumeration = "#[derive(Default)]\npub struct Marker;\npub enum Choice { No, Yes }\npub struct Other;\npub trait Action { fn action(&self); }\nimpl Action for Marker { fn action(&self) {} }\nimpl Action for Other { fn action(&self) {} }\npub fn caller(derived: Marker, other: Other) { let _ = Choice::Yes; derived.action(); other.action(); }\n";
    let variant = definition_in_workspace(
        &[("src/lib.rs", enumeration)],
        "src/lib.rs",
        "Choice::Yes;",
        "Yes",
    );
    assert_eq!(
        variant.status,
        DefinitionLookupStatus::Resolved,
        "{variant:#?}"
    );
    assert_eq!(variant.definitions.len(), 1, "{variant:#?}");
    for receiver in ["derived", "other"] {
        let marker = format!("{receiver}.action");
        let member = definition_in_workspace(
            &[("src/lib.rs", enumeration)],
            "src/lib.rs",
            &marker,
            "action",
        );
        assert_eq!(
            member.status,
            DefinitionLookupStatus::Resolved,
            "{member:#?}"
        );
        assert_eq!(member.definitions.len(), 1, "{member:#?}");
    }
    // Reduced from the two-module #4964 Vector diagnosis. The macro is an
    // imported, declared external attribute, with no expansion available.
    let manifest = "[package]\nname = \"generated_surface\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmacro-lib = \"1\"\nderivative = \"1\"\n";
    let batch = "use macro_lib::configurable_component;\nuse derivative::Derivative;\n#[derive(Derivative)]\n#[derivative(Clone)]\npub struct Auxiliary;\n#[configurable_component]\npub struct BatchConfig<D, S = Unmerged> { pub settings: D, state: S }\npub struct Unmerged;\npub struct Settings;\nimpl<D, S> BatchConfig<D, S> { pub fn validate(&self) {} }\npub trait Marker { fn trait_only(&self); }\nimpl<D, S> Marker for BatchConfig<D, S> { fn trait_only(&self) {} }\npub fn absent() { MissingName; }\n";
    let app = "mod batch;\nuse batch::{BatchConfig, Settings, Marker};\nstruct HoneycombConfig { batch: BatchConfig<Settings> }\nfn caller(batch: BatchConfig<Settings>) { batch.validate(); batch.trait_only(); let _ = &batch.settings; let _ = &batch.generated_field; batch.generated_member(); }\n";
    let files = [
        ("Cargo.toml", manifest),
        ("src/lib.rs", app),
        ("src/batch.rs", batch),
    ];
    for name in ["BatchConfig", "Settings"] {
        let outcome =
            definition_in_workspace(&files, "src/lib.rs", "batch: BatchConfig<Settings> }", name);
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{name}: {outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{name}: {outcome:#?}");
    }
    let absent = definition_in_workspace(&files, "src/batch.rs", "MissingName;", "MissingName");
    assert_eq!(
        absent.status,
        DefinitionLookupStatus::UnresolvableImportBoundary,
        "{absent:#?}"
    );
    assert!(absent.definitions.is_empty(), "{absent:#?}");
    assert!(
        absent
            .diagnostics
            .iter()
            .any(|item| item.kind == "GeneratedItemSurface"),
        "{absent:#?}"
    );
    for name in ["validate", "settings"] {
        let marker = format!("batch.{name}");
        let member = definition_in_workspace(&files, "src/lib.rs", &marker, name);
        assert_eq!(
            member.status,
            DefinitionLookupStatus::Resolved,
            "{name}: {member:#?}"
        );
        assert_eq!(member.definitions.len(), 1, "{name}: {member:#?}");
    }
    let trait_member =
        definition_in_workspace(&files, "src/lib.rs", "batch.trait_only", "trait_only");
    assert_eq!(trait_member.definitions.len(), 1, "{trait_member:#?}");
    assert!(
        trait_member
            .diagnostics
            .iter()
            .all(|item| item.kind != "GeneratedItemSurface"),
        "found trait members gain no generated obligation: {trait_member:#?}"
    );
    for name in ["generated_member", "generated_field"] {
        let marker = format!("batch.{name}");
        let member = definition_in_workspace(&files, "src/lib.rs", &marker, name);
        assert!(
            matches!(
                member.status,
                DefinitionLookupStatus::Incomplete
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ),
            "{name}: {member:#?}"
        );
        assert_eq!(member.definitions.len(), 0, "{name}: {member:#?}");
        assert!(
            member
                .diagnostics
                .iter()
                .any(|item| item.kind == "GeneratedItemSurface"),
            "{name} retains its member surface: {member:#?}"
        );
    }
}

#[test]
#[hardwon("#5172: inactive cfg_if arm macros leaked name and member frontiers")]
fn cfg_if_unsupported_macro_frontiers_follow_cfg_placement() {
    let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2024\"\n";
    for (condition, active) in [
        ("all()", true),
        ("unknown_build_flag", true),
        ("any()", false),
    ] {
        let source = format!(
            r#"
pub struct Local;
impl Local {{ pub fn existing(&self) {{}} }}
mod helpers {{ pub fn imported_item() {{}} }}
use helpers::imported_item as imported;
pub fn ordinary() {{}}
cfg_if::cfg_if! {{ if #[cfg({condition})] {{ unsupported_items! {{}} }} }}
pub fn caller(value: Local) {{ ordinary(); imported(); missing_name(); value.existing(); }}
"#
        );
        for (marker, name, expected) in [
            ("ordinary();", "ordinary", DefinitionLookupStatus::Resolved),
            ("imported();", "imported", DefinitionLookupStatus::Resolved),
            (
                "missing_name();",
                "missing_name",
                if active {
                    DefinitionLookupStatus::Incomplete
                } else {
                    DefinitionLookupStatus::NoDefinition
                },
            ),
            (
                "value.existing();",
                "existing",
                if active {
                    DefinitionLookupStatus::Incomplete
                } else {
                    DefinitionLookupStatus::Resolved
                },
            ),
        ] {
            let outcome = definition_in_workspace(
                &[("Cargo.toml", manifest), ("src/lib.rs", &source)],
                "src/lib.rs",
                marker,
                name,
            );
            assert_eq!(
                outcome.status, expected,
                "{condition} {marker}: {outcome:#?}"
            );
            if expected == DefinitionLookupStatus::Incomplete {
                assert!(!outcome.diagnostics.is_empty(), "{outcome:#?}");
            }
            if name != "missing_name" {
                assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
                let expected_name = match name {
                    "imported" => "app.helpers.imported_item",
                    "existing" => "app.Local.existing",
                    _ => "app.ordinary",
                };
                assert_eq!(
                    outcome.definitions[0].fq_name(),
                    expected_name,
                    "{outcome:#?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#5172: cfg_if ordinary items and ordered alternatives remained generated surfaces")]
fn cfg_if_first_match_else_if_else_and_unknown_context() {
    let source = r#"pub mod platform {
cfg_if::cfg_if! {
    if #[cfg(feature = "first")] {
        pub fn first() {}
        pub use crate::helpers::first_target as selected;
        pub mod selected_mod { pub use crate::helpers::first_target as run; }
    } else if #[cfg(feature = "second")] {
        pub fn second() {}
        pub use crate::helpers::second_target as selected;
        pub mod selected_mod { pub use crate::helpers::second_target as run; }
    } else {
        pub fn last() {}
        pub use crate::helpers::last_target as selected;
        pub mod selected_mod { pub use crate::helpers::last_target as run; }
    }
}
pub fn caller() { first(); second(); last(); selected(); selected_mod::run(); }
}
pub mod helpers {
    pub fn first_target() {}
    pub fn second_target() {}
    pub fn last_target() {}
}
"#;
    // Members activate every declared feature (#12164), so inactive alternatives use undeclared features.
    for (features, selected) in [
        ("first = []\nsecond = []", "first"),
        ("second = []", "second"),
        ("", "last"),
    ] {
        let manifest = format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\n{features}\n"
        );
        for name in ["first", "second", "last"] {
            let outcome = definition_in_workspace(
                &[("Cargo.toml", &manifest), ("src/lib.rs", source)],
                "src/lib.rs",
                &format!("{name}();"),
                name,
            );
            if name == selected {
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::Resolved,
                    "{features} {name}: {outcome:#?}"
                );
                assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
            } else {
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::NoDefinition,
                    "{features} {name}: {outcome:#?}"
                );
                assert!(outcome.definitions.is_empty(), "{outcome:#?}");
            }
        }
        for (marker, name) in [("selected();", "selected"), ("selected_mod::run();", "run")] {
            let outcome = definition_in_workspace(
                &[("Cargo.toml", &manifest), ("src/lib.rs", source)],
                "src/lib.rs",
                marker,
                name,
            );
            assert_eq!(
                outcome.status,
                DefinitionLookupStatus::Resolved,
                "{features} {marker}: {outcome:#?}"
            );
            assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
            assert_eq!(
                outcome.definitions[0].terminal_name(),
                format!("{selected}_target")
            );
        }
    }
    let source = source.replace("feature = \"first\"", "unknown_build_flag");
    let manifest = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\ndefault = [\"second\"]\nsecond = []\n";
    for name in ["first", "second", "selected"] {
        let outcome = definition_in_workspace(
            &[("Cargo.toml", manifest), ("src/lib.rs", &source)],
            "src/lib.rs",
            &format!("{name}();"),
            name,
        );
        assert!(
            matches!(
                outcome.status,
                DefinitionLookupStatus::Incomplete
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            ),
            "{name}: {outcome:#?}"
        );
    }
}

fn definition_in_workspace(
    files: &[(&str, &str)],
    path: &str,
    marker: &str,
    name: &str,
) -> DefinitionLookupOutcome {
    let mut project = InlineTestProject::with_language(Language::Rust);
    for (file, text) in files {
        project = project.file(*file, *text);
    }
    let fixture = project.build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    let source = files
        .iter()
        .find(|(file, _)| *file == path)
        .expect("the reference file is a fixture file")
        .1;
    let start = source.find(marker).expect("marker is in the fixture")
        + marker.find(name).expect("marker contains the name");
    let mut site = reference_site_from_range(source, start, start + name.len());
    site.path = path.to_owned();
    let file = fixture.file(path);
    let tree = rust_tree(source);
    complete_definition(resolve_rust_definition_bounded(BoundedReceiverQuery {
        analyzer: &analyzer,
        file: &file,
        source,
        tree: Some(&tree),
        site: &site,
        budget: ReceiverAnalysisBudget::default(),
        cancellation: None,
    }))
}

fn generic_parameter_member_evidence(outcome: &DefinitionLookupOutcome) -> Vec<serde_json::Value> {
    outcome
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "GenericParameterMember")
        .map(|diagnostic| {
            serde_json::from_str::<serde_json::Value>(&diagnostic.message).unwrap()["evidence"][0]
                .clone()
        })
        .collect()
}

fn return_type_self_site(
    source: &str,
    tree: &tree_sitter::Tree,
    function_name: &str,
) -> ResolvedReferenceSite {
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_item" {
            let name = node
                .child_by_field_name("name")
                .expect("a function item names its declaration");
            if name
                .utf8_text(source.as_bytes())
                .expect("fixture names are utf8")
                == function_name
            {
                // `function_item` points its `return_type` field straight at
                // the `_type` node, so `-> Self` has no wrapper to descend
                // through and the bare type is that node.
                let self_type = node
                    .child_by_field_name("return_type")
                    .expect("the fixture function declares a return type");
                assert_eq!(
                    self_type.kind(),
                    "type_identifier",
                    "the fixture return type is a bare type name",
                );
                assert_eq!(
                    self_type
                        .utf8_text(source.as_bytes())
                        .expect("fixture types are utf8"),
                    "Self",
                    "the fixture return type is the bare Self type",
                );
                let range = self_type.byte_range();
                return reference_site_from_range(source, range.start, range.end);
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    panic!("fixture has no function named {function_name:?}");
}

fn assert_import_alternatives(
    analyzer: &RustAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    site: &ResolvedReferenceSite,
) {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    let answers = resolve_point_answers(analyzer, file, site);
    assert_eq!(
        answers.len(),
        3,
        "the range includes every namespace, including complete-empty alternatives"
    );
    let metadata = answers
        .iter()
        .map(|answer| answer.resolution.site_metadata().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        metadata
            .iter()
            .map(|site| site.namespace())
            .collect::<std::collections::BTreeSet<_>>(),
        [
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Macro
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        metadata
            .iter()
            .map(|site| site.site())
            .collect::<std::collections::HashSet<_>>()
            .len(),
        3
    );
    assert!(answers.iter().all(|answer| matches!(
        answer.resolution.binding().completion(),
        ResolutionCompletion::Complete
    )));
}

fn assert_enum_receiver_expression_type(expression: &str) {
    let source = "enum State { Unit, Tuple(u8), Struct { value: u8 } } impl State { fn run(&self) {} } fn call() { State::Unit.run(); State::Tuple(1).run(); (State::Struct { value: 1 }).run(); }";
    let outcome = complete_type(run_type(
        source,
        expression,
        ReceiverAnalysisBudget::default(),
        None,
    ));
    assert_eq!(
        outcome.status,
        TypeLookupStatus::Resolved,
        "{expression}: {outcome:#?}"
    );
    assert_eq!(
        outcome
            .types
            .iter()
            .map(|ty| ty.fqn.as_str())
            .collect::<Vec<_>>(),
        ["native_points.State"],
        "{expression}: {outcome:#?}"
    );
}

#[test]
fn rust_definition_batch_reuses_one_selected_operation_per_file() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_definition_batch_with_source;

    let source = "pub struct Item; pub fn run() { let first = Item; let second = Item; }";
    let (project, _) = rust_source_project(source);
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let file = project.file("src/lib.rs");
    let requests = source
        .match_indices("Item")
        .skip(1)
        .map(|(start, name)| DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + name.len()),
        })
        .collect::<Vec<_>>();
    assert_eq!(requests.len(), 2);

    reset_rust_definition_operation_open_count_for_test();
    let batched = resolve_definition_batch_with_source(
        workspace.analyzer(),
        requests.clone(),
        file.clone(),
        Arc::from(source),
    );
    assert_eq!(rust_definition_operation_open_count_for_test(), 1);

    reset_rust_definition_operation_open_count_for_test();
    let separate = requests
        .iter()
        .cloned()
        .map(|request| {
            resolve_definition_batch_with_source(
                workspace.analyzer(),
                vec![request],
                file.clone(),
                Arc::from(source),
            )
            .pop()
            .expect("one separate request has one outcome")
        })
        .collect::<Vec<_>>();
    assert_eq!(rust_definition_operation_open_count_for_test(), 2);

    for (batched, separate) in batched.iter().zip(separate) {
        assert_eq!(batched.status, DefinitionLookupStatus::Resolved);
        assert_eq!(batched.status, separate.status);
        assert_eq!(batched.definitions.len(), 1);
        assert_eq!(
            batched.definitions[0].declaration_id(),
            separate.definitions[0].declaration_id(),
        );
    }
}

fn check_incomplete_macro_frontier_reuse(repetitions: usize) {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::take_macro_frontier_cache_counts_for_test;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::take_selection_open_counts_for_test;

    // The same external Option receiver questions that recur in the depth
    // cutoff fixture, with multiple cleanup members in one procedure.
    let source = r#"pub trait Base { fn base() -> Self; }
pub trait Sub: Base + external::Unknown {}
pub fn leak<T: Sub>(password: &str, outer: Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<Option<i32>>>>>>>>>>>>) -> i32 {
    T::base();
    let step0 = outer.expect("step");
    let step1 = step0.expect("step");
    let step2 = step1.expect("step");
    let step3 = step2.expect("step");
    let step4 = step3.expect("step");
    let step5 = step4.expect("step");
    let step6 = step5.expect("step");
    let step7 = step6.expect("step");
    let step8 = step7.expect("step");
    let step9 = step8.expect("step");
    let step10 = step9.expect("step");
    step10.expect(password)
}
"#;
    let (project, rust) = rust_source_project(source);
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let file = project.file("src/lib.rs");
    let tree = rust_tree(source);
    let site = reference_site(source, "base");
    let cancellation = CancellationToken::new();
    let factory = RustDefinitionOperationFactory::new(analyzer, &cancellation).unwrap();
    let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
        analyzer,
        Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new()),
        "policy=test.incomplete-frontier".to_owned(),
    );
    let run = || {
        let (answer, reads) = capture_query_reads(analyzer, || {
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                factory.open(&cancellation).unwrap()
            else {
                panic!("ready operation")
            };
            let mut operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
            factory.resolve(
                &mut operation,
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: Some(&cancellation),
                },
            )
        });
        let BoundedResolution::Complete { value, .. } = &answer else {
            panic!("complete lookup: {answer:?}")
        };
        assert_eq!(
            value.status,
            DefinitionLookupStatus::Incomplete,
            "{answer:?}"
        );
        assert!(
            value.incomplete_evidence.as_ref().is_some_and(|evidence| {
                matches!(&evidence.completion,
                    brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion::Incomplete(reasons)
                    if reasons.iter().any(|reason| matches!(reason,
                        brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason::OpenBoundary {
                            status: brokk_bifrost_analysis::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                            ..
                        }
                    ))
                )
            }),
            "{answer:?}"
        );
        (
            format!("{answer:?}"),
            format!("{:?}", reads.keys()),
            reads.unattributed_reads(),
            reads.execution_dependences(),
        )
    };
    take_macro_frontier_cache_counts_for_test();
    take_selection_open_counts_for_test();
    let first = run();
    for _ in 1..repetitions {
        assert_eq!(first, run(), "retained answers and read channels");
    }
    let (hits, preparations) = take_macro_frontier_cache_counts_for_test();
    let (fresh, reused) = take_selection_open_counts_for_test();
    eprintln!(
        "#12167 operations={repetitions} exact_set={hits} preparations={preparations} fresh={fresh} retained={reused}"
    );
    assert_eq!(
        hits,
        repetitions - 1,
        "second and later operations hit exact_set"
    );
    assert_eq!(preparations, 1);
    assert!(reused > 0 && fresh <= 1, "fresh={fresh}, retained={reused}");
    set_macro_frontier_cache_disabled_for_test(true);
    // Open without the receipt bridge for the cold control.
    let cold = {
        let (answer, reads) = capture_query_reads(analyzer, || {
            resolve_rust_definition_bounded(BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: Some(&cancellation),
            })
        });
        (
            format!("{answer:?}"),
            format!("{:?}", reads.keys()),
            reads.unattributed_reads(),
            reads.execution_dependences(),
        )
    };
    set_macro_frontier_cache_disabled_for_test(false);
    assert_eq!(
        first, cold,
        "retained selection equals cold answers and receipts"
    );
}

#[test]
#[hardwon("#12167: an incomplete binding answer discarded the reader's macro frontier")]
fn incomplete_binding_macro_frontier_receipt_parity() {
    check_incomplete_macro_frontier_reuse(2);
}

#[test]
#[hardwon("#12167: repeated type-proof questions opened a fresh selection every time")]
fn incomplete_binding_macro_frontier_selection_counts() {
    check_incomplete_macro_frontier_reuse(8);
}

mod macro_retention_model_authority {
    use brokk_bifrost_analysis::analyzer::resolution::ExternalOwnerIdentity;
    use brokk_bifrost_analysis::analyzer::resolution::registry_vocabulary::ModeledExternalPackageIdentity;
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
        ModelOwnerAnswer, ModelProviderSelection, ModelSymbolRef, ModelTypeOwnerAnswer,
        SemanticModelOverlayBuildError, SemanticModelSymbol,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels;
    use brokk_bifrost_core::analyzer::model::Language;
    use std::sync::Arc;
    pub(super) struct Authority(pub &'static str);
    impl brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority
        for Authority
    {
        fn model_declared_types_named(
            &self,
            _language: &str,
            _names: &[&str],
        ) -> Result<
            std::sync::Arc<std::collections::HashSet<(String, String)>>,
            SemanticModelOverlayBuildError,
        > {
            unimplemented!("this fixture only reads the model identity")
        }
        fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>> {
            None
        }
        fn model_selected_groups(
            &self,
            _language: &str,
            _reference: &TypeRef,
            _selection: &ModelProviderSelection,
            _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<Vec<Vec<SemanticModelSymbol>>, SemanticModelOverlayBuildError> {
            unimplemented!("this fixture only reads the model identity")
        }
        fn model_type_owner(
            &self,
            _language: &str,
            _nominal: &TypeRef,
            _selection: &ModelProviderSelection,
            _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<ModelTypeOwnerAnswer<SemanticModelSymbol>, SemanticModelOverlayBuildError>
        {
            unimplemented!("this fixture only reads the model identity")
        }
        fn model_member_declarations(
            &self,
            _owner: &ModelSymbolRef,
            _selection: &ModelProviderSelection,
            _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<Option<ModelOwnerAnswer>, SemanticModelOverlayBuildError> {
            unimplemented!("this fixture only reads the model identity")
        }
        fn model_callable_results(
            &self,
            _callable: &ModelSymbolRef,
            _selection: &ModelProviderSelection,
            _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<Option<Vec<Option<TypeRef>>>, SemanticModelOverlayBuildError> {
            unimplemented!("this fixture only reads the model identity")
        }
        fn modeled_external_package_identity(
            &self,
            _language: Language,
            _import_path: &str,
        ) -> Option<ModeledExternalPackageIdentity> {
            None
        }
        fn declares_jvm_type(&self, _fqn: &str) -> bool {
            false
        }
        fn declared_jvm_owner(&self, _fqn: &str) -> Option<ExternalOwnerIdentity> {
            None
        }
        fn active_model_set_hash(&self) -> &str {
            self.0
        }
    }
}

#[test]
#[hardwon("#12167: retained macro frontiers replayed an unchecked model-set receipt")]
fn retained_macro_frontier_rejects_changed_models() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    let source = "macro_rules! identity { ($value:expr) => { $value }; } pub struct Item; pub fn run() { let _ = identity!(Item); }";
    let (project, rust) = rust_source_project(source);
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let file = project.file("src/lib.rs");
    let tree = rust_tree(source);
    let site = reference_site(source, "Item");
    let cancellation = CancellationToken::new();
    let snapshots = rust.inner.selected_workspace_snapshots();
    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
    let services =
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(analyzer);
    let factory = RustDefinitionOperationFactory::new(analyzer, &cancellation).unwrap();
    let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
        analyzer,
        Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new()),
        "policy=test.model-frontier".to_owned(),
    );
    let run = |hash, cache| {
        let (answer, reads) = capture_query_reads(analyzer, || {
            let input = rust
                .selected_resolution_operation_input(&snapshots, &languages, &[])
                .with_analyzer(&services)
                .with_model_authority(Some(Arc::new(macro_retention_model_authority::Authority(
                    hash,
                ))));
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = rust
                .inner
                .analyzer_store()
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("ready operation")
            };
            let mut operation = *operation;
            if cache {
                operation = operation.with_macro_frontier_reads(Box::new(analyzer));
            }
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers_for_files(&[file.rel_path()], &cancellation)
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            factory.resolve(
                &mut operation,
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: Some(&cancellation),
                },
            )
        });
        (
            format!("{answer:?}"),
            format!("{:?}", reads.keys()),
            reads.unattributed_reads(),
            reads.execution_dependences(),
        )
    };
    // Publish lazy macro capsules before checking a pristine retained front.
    run("first", false);
    take_macro_frontier_cache_counts_for_test();
    run("first", true);
    take_macro_frontier_cache_counts_for_test();
    run("first", true);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test(),
        (1, 0),
        "the unchanged model authority reuses its certified front"
    );
    let changed = run("second", true);
    let (hits, preparations) = take_macro_frontier_cache_counts_for_test();
    assert_eq!(hits, 0);
    assert_eq!(preparations, 1);
    assert_eq!(
        changed,
        run("second", false),
        "changed authority equals cold answers and receipts"
    );
}

#[test]
#[hardwon("#11281+#8410: projected macro inputs lost import bindings and repeated frontier work")]
fn repeated_macro_point_reads_match_unshared_preparation() {
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::take_macro_frontier_cache_counts_for_test;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::take_macro_frontier_data_version_misses_for_test;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };

    let source = "macro_rules! identity { ($value:expr) => { $value }; } \
                  use identity as renamed; pub struct Item; pub fn run() { \
                  let _first = renamed!(Item); let _second = renamed!(Item); }";
    let (project, _) = rust_source_project(source);
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let sites = source
        .match_indices("Item")
        .skip(1)
        .map(|(start, name)| DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + name.len()),
        })
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 2);
    let run = || {
        let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
            analyzer,
            Arc::new(ReadLedger::new()),
            "policy=test.macro-frontier partition=src/lib.rs".to_owned(),
        );
        sites
            .iter()
            .map(|request| {
                let (answer, reads) = capture_query_reads(analyzer, || {
                    resolve_definition_batch_with_source(
                        analyzer,
                        vec![request.clone()],
                        file.clone(),
                        Arc::from(source),
                    )
                });
                assert_eq!(answer.len(), 1, "{answer:#?}");
                assert_eq!(
                    answer[0].status,
                    DefinitionLookupStatus::Resolved,
                    "{answer:#?}"
                );
                assert_eq!(answer[0].definitions.len(), 1, "{answer:#?}");
                assert_eq!(answer[0].definitions[0].terminal_name(), "Item");
                (
                    format!("{answer:?}"),
                    format!("{:?}", reads.keys()),
                    reads.unattributed_reads(),
                    reads.execution_dependences(),
                )
            })
            .collect::<Vec<_>>()
    };

    set_macro_frontier_cache_disabled_for_test(true);
    let _ = take_macro_frontier_cache_counts_for_test();
    let _ = take_macro_frontier_data_version_misses_for_test();
    let unshared = run();
    let (unshared_hits, unshared_preparations) = take_macro_frontier_cache_counts_for_test();
    set_macro_frontier_cache_disabled_for_test(false);
    let shared = run();
    let (shared_hits, shared_preparations) = take_macro_frontier_cache_counts_for_test();

    assert_eq!(unshared, shared, "per-site answers and all read channels");
    assert_eq!(unshared_hits, 0);
    assert!(
        unshared_preparations >= 2,
        "both unshared sites prepare a macro frontier"
    );
    assert_eq!(
        shared_preparations, 1,
        "the second site adopts the first frontier"
    );
    assert_eq!(shared_hits, 1, "one exact-set reader cache hit");

    workspace
        .store()
        .expect("inline workspace has a store")
        .advance_data_version_for_test();
    let (after_write_answer, after_write_reads) = capture_query_reads(analyzer, || {
        resolve_definition_batch_with_source(
            analyzer,
            vec![sites[0].clone()],
            file.clone(),
            Arc::from(source),
        )
    });
    let after_write = (
        format!("{after_write_answer:?}"),
        format!("{:?}", after_write_reads.keys()),
        after_write_reads.unattributed_reads(),
        after_write_reads.execution_dependences(),
    );
    let (after_write_hits, after_write_preparations) = take_macro_frontier_cache_counts_for_test();
    assert_eq!(after_write, shared[0]);
    assert_eq!(after_write_hits, 0, "main.data_version changed");
    assert_eq!(
        after_write_preparations, 1,
        "writer commit forces preparation"
    );
    assert_eq!(take_macro_frontier_data_version_misses_for_test(), 1);
}

#[test]
#[hardwon("#9239: retained Rust macro frontiers skipped derive-helper closure on warm readers")]
fn retained_macro_frontier_preserves_derive_helper_decisions() {
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };

    let source = "use super::*; pub struct Item { value: Value } \
                  pub fn f(item: &mut Item) { if let Value::Flow { value } = &mut item.value { let _ = value; } } \
                  #[derive(Debug, Serialize)] #[serde(tag = \"result_type\")] \
                  pub enum Value { Flow { value: u8 } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"derive_frontier\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nserde = \"1\"\n",
        )
        .file("src/lib.rs", "mod results; use serde::Serialize;")
        .file("src/results.rs", source)
        .build();
    let rust = RustAnalyzer::new(project.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let file = project.file("src/results.rs");
    let start = source.find("Value::Flow").unwrap() + "Value::".len();
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(start),
        end_byte: Some(start + "Flow".len()),
    };
    let lookup = || {
        let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
            analyzer,
            Arc::new(ReadLedger::new()),
            "policy=test.derive-helper".to_owned(),
        );
        let answer = resolve_definition_batch_with_source(
            analyzer,
            vec![request.clone()],
            file.clone(),
            Arc::from(source),
        );
        assert_eq!(answer.len(), 1);
        assert_eq!(
            answer[0].status,
            DefinitionLookupStatus::Resolved,
            "{answer:#?}"
        );
        assert_eq!(answer[0].definitions[0].terminal_name(), "Flow");
        format!("{answer:?}")
    };
    set_macro_frontier_cache_disabled_for_test(false);
    let _ = take_macro_frontier_cache_counts_for_test();
    let prepare = || {
        let cancellation = CancellationToken::new();
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("selected Rust operation must open");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(&[file.rel_path()], &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        let enabled = operation.derive_helper_decisions_enabled_for_test();
        operation.observe_macro_retention_result(true);
        enabled
    };
    assert!(
        prepare(),
        "cold preparation enables derive-helper decisions"
    );
    assert!(prepare(), "adoption restores derive-helper decisions");
    assert_eq!(take_macro_frontier_cache_counts_for_test().0, 1);
    let warm = lookup();
    set_macro_frontier_cache_disabled_for_test(true);
    let cold = lookup();
    set_macro_frontier_cache_disabled_for_test(false);
    assert_eq!(cold, warm);
}

#[test]
#[hardwon(
    "#10225: an unusable macro frontier closed the pooled reader, five fresh connections per procedure"
)]
fn incomplete_macro_frontier_clears_and_reuses_reader() {
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_reader_discards_for_test,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::set_force_macro_reader_close_for_test;
    use brokk_bifrost_analysis::analyzer::store::take_pooled_reader_closes_for_test;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };

    let source = "mod plain; macro_rules! identity { ($value:expr) => { $value }; } \
                  pub struct Item; pub fn run() { let _ = identity!(Item); }";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"macro_reader_clear\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", source)
        .file("src/plain.rs", "pub fn plain() -> u32 { 1 }")
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let project = fixture;
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::new();
    let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
        analyzer,
        Arc::new(ReadLedger::new()),
        "policy=test.macro-reader-clear".to_owned(),
    );
    let _ = take_macro_reader_discards_for_test();
    let _ = take_pooled_reader_closes_for_test();
    let first_serial = {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("selected Rust operation must open");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(&[file.rel_path()], &cancellation)
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        let first_serial = operation
            .pooled_reader_serial_for_test()
            .expect("pooled reader");
        operation.observe_macro_retention_result(false);
        drop(operation);
        assert!(
            rust.analyzer_store()
                .idle_resolution_reader_serials_for_test()
                .contains(&first_serial)
        );
        assert_eq!(
            rust.analyzer_store()
                .idle_resolution_reader_serials_for_test(),
            vec![first_serial]
        );
        first_serial
    };
    assert_eq!(take_macro_reader_discards_for_test(), 0);
    // A failed baseline check closes the reader without counting a macro
    // discard, so this is what proves the cleaned reader went back to the pool.
    assert_eq!(take_pooled_reader_closes_for_test(), 0);
    let report = rust.open_selected_rust_operation(&cancellation);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap() else {
        panic!("next Rust operation must open");
    };
    assert_eq!(
        operation.pooled_reader_serial_for_test(),
        Some(first_serial)
    );
    drop(operation);
    let lookup = || {
        let start = source.rfind("Item").unwrap();
        let answer = resolve_definition_batch_with_source(
            analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 4),
            }],
            file.clone(),
            Arc::from(source),
        );
        assert_eq!(
            answer[0].status,
            DefinitionLookupStatus::Resolved,
            "{answer:#?}"
        );
        format!("{answer:?}")
    };
    let pooled = lookup();
    let report = rust.open_selected_rust_operation(&cancellation);
    let SelectedResolutionOperationOpenOutcome::Ready(close_operation) = report.outcome.unwrap()
    else {
        panic!("pooled Rust operation must open before forced close");
    };
    set_force_macro_reader_close_for_test(true);
    drop(close_operation);
    let report = rust.open_selected_rust_operation(&cancellation);
    let SelectedResolutionOperationOpenOutcome::Ready(fresh_operation) = report.outcome.unwrap()
    else {
        panic!("fresh Rust operation must open");
    };
    drop(fresh_operation);
    let fresh = lookup();
    set_force_macro_reader_close_for_test(false);
    assert_eq!(pooled, fresh);
}

#[test]
#[hardwon("#9239: a failed post-copy macro cap returned grown TEMP pages to the reader pool")]
fn macro_admission_refusal_preserves_answer_without_shadow_pages() {
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        set_macro_admission_refusal_for_test, take_macro_reader_discards_for_test,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };

    let source = "macro_rules! identity { ($value:expr) => { $value }; } \
                  pub struct Item; pub fn run() { let _ = identity!(Item); }";
    let (project, _) = rust_source_project(source);
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
        analyzer,
        Arc::new(ReadLedger::new()),
        "policy=test.macro-cap".to_owned(),
    );
    let start = source.rfind("Item").unwrap();
    let _ = take_macro_reader_discards_for_test();
    set_macro_admission_refusal_for_test(true);
    let answer = resolve_definition_batch_with_source(
        analyzer,
        vec![DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 4),
        }],
        file,
        Arc::from(source),
    );
    set_macro_admission_refusal_for_test(false);
    assert_eq!(
        answer[0].status,
        DefinitionLookupStatus::Resolved,
        "{answer:#?}"
    );
    assert_eq!(
        take_macro_reader_discards_for_test(),
        0,
        "admission refusal creates no retained TEMP shadow"
    );
}
#[test]
#[hardwon("#11408: unclassified definition lookups refused deterministic derivations")]
fn native_lookup_content_stop_is_classified_at_observation() {
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};

    const SOURCE: &str = "macro_rules! probe { () => { self::thing() }; }";
    let (fixture, _) = rust_source_project(SOURCE);
    let workspace = fixture.certified_workspace_analyzer(
        brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
    );
    let file = fixture.file("src/lib.rs");
    let tree = rust_tree(SOURCE);
    let site = reference_site(SOURCE, "self");
    for cancelled in [false, true] {
        let token = CancellationToken::default();
        if cancelled {
            token.cancel();
        }
        let outcome = resolve_rust_definition_bounded(BoundedReceiverQuery {
            analyzer: workspace.analyzer(),
            file: &file,
            source: SOURCE,
            tree: Some(&tree),
            site: &site,
            budget: ReceiverAnalysisBudget::default(),
            cancellation: Some(&token),
        });
        if cancelled {
            assert!(matches!(outcome, BoundedResolution::Cancelled { .. }));
        } else {
            let BoundedResolution::Complete { ref value, .. } = outcome else {
                panic!("unexpected lookup: {outcome:?}");
            };
            assert_eq!(value.status, DefinitionLookupStatus::Incomplete);
        }
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let proof_scope = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
        crate::analyzer::rust::std_types::observe_proof_resolution(&outcome);
        drop(proof_scope);
        assert_eq!(
            scope.captured_read_incompleteness(),
            [QueryReadIncomplete::ProofStopped {
                reason: if cancelled {
                    "cancelled"
                } else {
                    "resolution_macro_expansion_context_required"
                },
                cause: if cancelled {
                    Some(DerivationExecutionCause::Cancelled)
                } else {
                    Some(DerivationExecutionCause::Provider)
                },
            }]
        );
    }
}

#[test]
#[hardwon("#11945: foreign missing projections must record every deciding target file")]
fn unprojected_definition_records_foreign_selected_files() {
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::unprojected_rows_reason;
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionUnavailable;
    use brokk_bifrost_analysis::analyzer::{ReadLedger, i_analyzer::AnalyzerQueryScope};
    let source = "mod a; mod b; pub fn run() {}";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"projection_reads\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", source)
        .file("src/a.rs", "pub enum A { Variant }")
        .file("src/b.rs", "pub enum B { Variant }")
        .build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    let cancellation = CancellationToken::default();
    let factory = RustDefinitionOperationFactory::new(&analyzer, &cancellation).unwrap();
    let SelectedResolutionOperationOpenOutcome::Ready(operation) =
        factory.open(&cancellation).unwrap()
    else {
        panic!("selected fixture operation");
    };
    // Inject the parser/store boundary shape rather than relying on a source
    // construct that happens to lack CodeUnits in the current Rust adapter.
    let rows = ["src/a.rs", "src/b.rs"]
        .into_iter()
        .enumerate()
        .map(|(ordinal, path)| {
            (
                SemanticId::operation_local(ordinal as u64 + 1),
                SelectedRustSourceDefinition::WithoutUnit {
                    source_file: fixture.file(path),
                    declaration_range: None,
                },
            )
        })
        .collect::<Vec<_>>();
    let reason = unprojected_rows_reason(operation.mount_table(), &rows).unwrap();
    let ledger = Arc::new(ReadLedger::new());
    let _scope = AnalyzerQueryScope::with_policy_unit_read_ledger(
        &analyzer,
        ledger.clone(),
        "policy=test.projection-reads".to_owned(),
    );
    let file = fixture.file("src/lib.rs");
    let tree = rust_tree(source);
    let site = reference_site(source, "run");
    let query = crate::analyzer::rust::test_support::bounded_receiver_query(
        &analyzer,
        &file,
        source,
        Some(&tree),
        &site,
        ReceiverAnalysisBudget::default(),
        None,
    );
    let outcome = adapt_definition_value(
        &query,
        SelectedRustCallerReferenceOutcome::Operation(
            SelectedResolutionOperationOutcome::Unavailable(
                SelectedResolutionUnavailable::MissingDefinitionUnit {
                    reason,
                    storage_language: "rust".to_owned(),
                    persisted_relative_path: "src/lib.rs".to_owned(),
                },
            ),
        ),
        &mut CallEvidence::default(),
        &cancellation,
        &operation,
    );
    assert!(matches!(
        outcome.incomplete_evidence.unwrap().reasons.as_slice(),
        [DefinitionLookupReason::UnprojectedDefinition { .. }]
    ));
    for path in ["src/a.rs", "src/b.rs"] {
        let oid = operation
            .mount_table()
            .blob_oid_for_path("rust", path)
            .unwrap()
            .unwrap();
        assert!(
            ledger.keys().contains(&ReadKey::file(
                Language::Rust,
                path.to_owned(),
                oid,
                brokk_bifrost_core::gitblob::ParseVariant::Empty
            )),
            "{path}: {:?}",
            ledger.keys()
        );
    }
}

#[test]
#[hardwon("#11950: a primitive's missing definition unit was an operational stop")]
fn primitive_universe_certificate_records_own_reads_and_refuses_shadows() {
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
    use brokk_bifrost_analysis::analyzer::{IAnalyzer, ReadLedger, i_analyzer::AnalyzerQueryScope};
    for (prefix, root_source, config, certifies) in [
        ("", "mod mysql;", "", true),
        (
            "#[allow(dead_code)] struct Allowed;",
            "mod mysql;",
            "",
            true,
        ),
        ("type str = u8;", "mod mysql;", "", false),
        ("mod str {}", "mod mysql;", "", false),
        ("use other::Thing as str;", "mod mysql;", "", false),
        ("use other::Thing as r#str;", "mod mysql;", "", false),
        ("", "extern crate x as r#str; mod mysql;", "", false),
        ("", "make_extern!(); mod mysql;", "", false),
        (
            "",
            "mod mysql;",
            "[build]\nrustflags = [\"--extern=str=missing.rlib\"]",
            false,
        ),
        (
            "",
            "mod mysql;",
            "[build]\nrustflags = [\"-C\", \"opt-level=0\"]",
            true,
        ),
        (
            "use core::str; fn decode(b: &[u8]) { let _ = str::from_utf8(b); }",
            "mod mysql;",
            "",
            false,
        ),
        ("use other::*;", "mod mysql;", "", false),
        ("fn nested<str>() {}", "mod mysql;", "", false),
        ("fn nested() { type str = u8; }", "mod mysql;", "", false),
        ("macro_rules! make { () => {} }", "mod mysql;", "", false),
        ("include!(\"generated.rs\");", "mod mysql;", "", false),
        (
            "#[derive(Unknown)] struct Derived;",
            "mod mysql;",
            "",
            false,
        ),
        ("#[unknown] struct Attributed;", "mod mysql;", "", false),
        (
            "#[cfg_attr(test, unknown)] struct Attributed;",
            "mod mysql;",
            "",
            false,
        ),
        ("#[tokio::main] fn attributed() {}", "mod mysql;", "", false),
        ("", "extern crate x as str; mod mysql;", "", false),
        ("", "pub extern crate x as str; mod mysql;", "", false),
        ("", "extern crate x as harmless; mod mysql;", "", true),
        (
            "",
            "mod mysql;",
            "[build]\nrustflags = [\"--extern\", \"str=missing.rlib\"]",
            false,
        ),
    ] {
        let source =
            format!("{prefix}\nfn sink(_: &str) {{}}\npub fn query(sql: &str) {{ sink(sql); }}");
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"primitive_proof\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nx = \"1\"\n")
            .file("src/lib.rs", root_source)
            .file("src/mysql.rs", &source)
            .file(".cargo/config.toml", config)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let cancellation = CancellationToken::default();
        let factory = RustDefinitionOperationFactory::new(&analyzer, &cancellation).unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            factory.open(&cancellation).unwrap()
        else {
            panic!("selected operation")
        };
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_policy_unit_read_ledger(
            &analyzer,
            ledger.clone(),
            "policy=test.primitive-proof".to_owned(),
        );
        let file = fixture.file("src/mysql.rs");
        let tree = rust_tree(&source);
        let site = reference_site(&source, "str");
        let query = crate::analyzer::rust::test_support::bounded_receiver_query(
            &analyzer,
            &file,
            &source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        let reason = primitive_universe_reason(&query, &operation, &cancellation);
        assert_eq!(
            reason.is_ok(),
            certifies,
            "{prefix:?} {root_source:?} {config:?}; reason={reason:?}; keys={:?}",
            ledger.keys()
        );
        if certifies {
            assert!(
                !matches!(
                    reason,
                    Err(PrimitiveUniverseRefusal::ConfigurationIncomplete)
                ),
                "feature incompleteness cannot refuse the extern-name superset"
            );
            // The registry dependency has no retained manifest. This pins the
            // exact distinction: incomplete features, certified extern absence.
            let _frame = analyzer.operation_read_frame(&operation).unwrap();
            let targets = operation
                .rust_file_configuration_targets(file.rel_path(), &cancellation)
                .unwrap();
            for target in targets.targets {
                let key = super::super::configuration_kinds::RustUnitConfigurationKey {
                    manifest_path: target.manifest_path,
                    target_kind: target.target_kind,
                    target_name: target.target_name,
                };
                assert!(matches!(
                    analyzer.inner.derivations().unwrap().demand_in_operation::<
                        super::super::configuration_kinds::RustUnitConfiguration
                    >(&analyzer, &operation, &key),
                    brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded::Available {
                        complete: false, ..
                    }
                ));
            }
            assert_eq!(
                ledger.persistence_refusals(),
                0,
                "certification must not refuse its consumer's publication: {:?}",
                ledger.keys()
            );
            use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, LookupKind};
            use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind;
            for family in [
                IndexFamily::DefinitionIdentifier,
                IndexFamily::DefinitionExact,
                IndexFamily::DefinitionNormalizedTail,
            ] {
                assert!(
                    ledger.keys().contains(&ReadKey::index(family, "str")),
                    "missing primitive probe: {:?}",
                    ledger.keys()
                );
            }
            assert!(ledger.keys().iter().any(|key| matches!(key, ReadKey::Lookup { kind: LookupKind::Derivation(id), .. } if id.0 == crate::analyzer::rust::configuration_kinds::RustUnitConfiguration::ID.0)), "missing target configuration: {:?}", ledger.keys());
            for path in ["src/mysql.rs", "src/lib.rs"] {
                let oid = operation
                    .mount_table()
                    .blob_oid_for_path("rust", path)
                    .unwrap()
                    .unwrap();
                assert!(
                    ledger.keys().contains(&ReadKey::file(
                        Language::Rust,
                        path.to_owned(),
                        oid,
                        brokk_bifrost_core::gitblob::ParseVariant::Empty
                    )),
                    "own ledger missing {path}: {:?}",
                    ledger.keys()
                );
            }
        }
    }
}

#[test]
#[hardwon("#11950: a primitive certificate must not mix selected imports with different AST bytes")]
fn primitive_universe_certificate_refuses_unselected_ast_content() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    let source = "pub fn query(sql: &str) { let _ = str::len(sql); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"primitive_source_pin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", "mod mysql;\n")
        .file("src/mysql.rs", source)
        .build();
    let analyzer = RustAnalyzer::new(fixture.project_dyn());
    let cancellation = CancellationToken::default();
    let factory = RustDefinitionOperationFactory::new(&analyzer, &cancellation).unwrap();
    let SelectedResolutionOperationOpenOutcome::Ready(operation) =
        factory.open(&cancellation).unwrap()
    else {
        panic!("selected primitive operation");
    };
    let file = fixture.file("src/mysql.rs");
    let lookup = |text: &str| {
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let tree = rust_tree(text);
        let site = reference_site(text, "str");
        let query = crate::analyzer::rust::test_support::bounded_receiver_query(
            &analyzer,
            &file,
            text,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        primitive_universe_reason(&query, &operation, &cancellation)
    };
    assert!(lookup(source).is_ok(), "selected source certifies");
    assert!(
        lookup(&format!("// different reference AST\n{source}")).is_err(),
        "an AST from an unselected referencing source cannot certify"
    );
    // Keep the referencing file and selected operation unchanged. The new root
    // has no shadow either, but its AST cannot certify the selected old root.
    std::fs::write(
        fixture.file("src/lib.rs").abs_path(),
        "// edited root\nmod mysql;\n",
    )
    .unwrap();
    assert!(
        lookup(source).is_err(),
        "a live root edit cannot certify an old selection"
    );
}

#[test]
#[hardwon(
    "#12453: empty fronts in one operation seeded a cross-history hit on a later pristine front"
)]
fn empty_fronts_in_one_operation_do_not_seed_cross_history_hits() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperation, SelectedResolutionStageOutcome,
        take_macro_frontier_cache_counts_for_test,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"empty_front_history\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/lib.rs", "mod a; mod b;")
        .file("src/a.rs", "pub struct A;")
        .file("src/b.rs", "pub struct B;")
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture operation must open");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    let prepare = |operation: &SelectedResolutionOperation<'_, '_>, file: &str| {
        let (_, reads) = capture_query_reads(analyzer, || {
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers_for_files(&[Path::new(file)], &cancellation)
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
        });
        operation.observe_macro_retention_result(true);
        (
            operation.macro_front_state_digest_for_test().unwrap(),
            format!("{:?}", reads.keys()),
            reads.channels(),
        )
    };
    let sequence = open();
    prepare(&sequence, "src/a.rs");
    prepare(&sequence, "src/b.rs");
    drop(sequence);

    let warm = open();
    take_macro_frontier_cache_counts_for_test();
    let warm_b = prepare(&warm, "src/b.rs");
    let warm_counts = take_macro_frontier_cache_counts_for_test();
    warm.evict_macro_fronts_for_test();
    drop(warm);
    let cold = open();
    let cold_b = prepare(&cold, "src/b.rs");
    assert_eq!(
        warm_b, cold_b,
        "a later pristine B must not inherit A's checked-file bookkeeping"
    );
    assert_eq!(
        warm_counts.0, 0,
        "B after A was not a pristine input and must not seed a retained B"
    );
}

#[test]
fn pristine_macro_fronts_keep_file_sets_and_isolate_reader_histories() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_front_legacy_drops_for_test,
        take_macro_frontier_cache_counts_for_test,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::set_force_macro_reader_close_for_test;
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"front_sets\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/lib.rs", "mod a; mod b; mod empty;")
        .file(
            "src/a.rs",
            "macro_rules! a { () => { pub struct A; }; } a!();",
        )
        .file(
            "src/b.rs",
            "macro_rules! b { () => { pub struct B; }; } b!();",
        )
        .file("src/empty.rs", "pub struct Empty;")
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture operation must open");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    let prepare_set = |operation: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation<'_, '_>, files: &[&str]| {
        let paths = files.iter().map(Path::new).collect::<Vec<_>>();
        let (_, reads) = capture_query_reads(analyzer, || {
            assert!(matches!(operation.prepare_selected_macro_frontiers_for_files(&paths, &cancellation).unwrap(), SelectedResolutionStageOutcome::Ready));
        });
        operation.observe_macro_retention_result(true);
        (operation.macro_front_state_digest_for_test().unwrap(), format!("{:?}", reads.keys()), reads.channels())
    };
    let prepare = |operation: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation<'_, '_>, file: &str| prepare_set(operation,&[file]);
    // Publish lazy capsules before the cold/warm comparison; close this reader
    // so both reader histories below start at the same data_version origin.
    let setup = open();
    for file in ["src/a.rs", "src/b.rs", "src/empty.rs"] {
        prepare(&setup, file);
    }
    set_force_macro_reader_close_for_test(true);
    drop(setup);
    set_force_macro_reader_close_for_test(false);

    let first = open();
    let second = open();
    assert_ne!(
        first.pooled_reader_serial_for_test(),
        second.pooled_reader_serial_for_test()
    );
    assert_eq!(
        first.macro_front_data_version_for_test().unwrap(),
        second.macro_front_data_version_for_test().unwrap()
    );
    take_macro_frontier_cache_counts_for_test();
    let cold_a = prepare(&first, "src/a.rs");
    let cold_b = prepare(&second, "src/b.rs");
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        0,
        "distinct reader histories cannot share fronts"
    );
    assert_ne!(cold_a.0, cold_b.0);
    take_macro_front_legacy_drops_for_test();
    first.observe_macro_retention_result(false); // downstream incomplete
    let cancelled_consumer = BoundedResolution::Cancelled {
        work: Default::default(),
    };
    second.observe_macro_retention_result(macro_retention_allowed(&cancelled_consumer));
    drop(second);
    let after_cancelled = open();
    assert_eq!(prepare(&after_cancelled, "src/b.rs"), cold_b);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        1,
        "a cancelled downstream consumer does not invalidate its certified front"
    );
    drop(after_cancelled);
    drop(first); // first is most recently pooled, so the sequence stays on it.

    assert!(
        take_macro_front_legacy_drops_for_test() >= 2,
        "the old gate would discard both certified fronts"
    );
    let a = open();
    assert_eq!(prepare(&a, "src/a.rs"), cold_a);
    assert_eq!(take_macro_frontier_cache_counts_for_test().0, 1);
    // A non-pristine stage is a plain miss, even for the identical set.
    prepare(&a, "src/a.rs");
    assert_eq!(take_macro_frontier_cache_counts_for_test().0, 0);
    drop(a);
    let b = open();
    let same_reader_b = prepare(&b, "src/b.rs");
    assert_eq!(same_reader_b, cold_b);
    drop(b);
    let a = open();
    assert_eq!(prepare(&a, "src/a.rs"), cold_a);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        1,
        "A survives B on one reader"
    );
    a.evict_macro_fronts_for_test();
    drop(a);
    let a = open();
    assert_eq!(prepare(&a, "src/a.rs"), cold_a);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        0,
        "eviction recomputes the same front"
    );
    drop(a);
    let empty = open();
    let cold_empty = prepare(&empty, "src/empty.rs");
    drop(empty);
    let empty = open();
    take_macro_frontier_cache_counts_for_test();
    assert_eq!(prepare(&empty, "src/empty.rs"), cold_empty);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        1,
        "empty fronts are retained"
    );
    drop(empty);
    let restore = open();
    let pristine = restore.macro_front_state_digest_for_test().unwrap();
    brokk_bifrost_analysis::analyzer::store::resolution_operation::set_macro_restore_failure_for_test(true);
    let failure =
        restore.prepare_selected_macro_frontiers_for_files(&[Path::new("src/a.rs")], &cancellation);
    brokk_bifrost_analysis::analyzer::store::resolution_operation::set_macro_restore_failure_for_test(false);
    assert!(failure.is_err());
    assert!(
        brokk_bifrost_analysis::analyzer::store::resolution_operation::macro_restored_rows_for_test(
        ) > 0,
        "the rollback follows actual copied rows"
    );
    assert_eq!(
        restore.macro_front_state_digest_for_test().unwrap(),
        pristine,
        "failed restoration rolls all rows back"
    );
    assert_eq!(
        prepare(&restore, "src/a.rs"),
        cold_a,
        "the immutable front survives rollback"
    );
    drop(restore);
    let union = open();
    let cold_union = prepare_set(&union, &["src/a.rs", "src/b.rs"]);
    drop(union);
    take_macro_frontier_cache_counts_for_test();
    let reordered = open();
    assert_eq!(
        prepare_set(&reordered, &["src/b.rs", "src/a.rs", "src/a.rs"]),
        cold_union
    );
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        1,
        "canonical file sets admit reordered duplicate paths"
    );
}

#[test]
fn transient_macro_fronts_bypass_retention_and_match_cold_answers() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::take_macro_frontier_cache_counts_for_test;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };
    let source = "macro_rules! identity { ($v:expr) => { $v }; } pub struct Item; pub fn f() { let _ = identity!(Item); let _ = Item; }";
    let (project, _) = rust_source_project(source);
    let disk = RustAnalyzer::new(project.project_dyn());
    let file = project.file("src/lib.rs");
    let lookup =
        |analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer, source: &str, name: &str| {
            let start = source.rfind(name).unwrap();
            let (answer, reads) = capture_query_reads(analyzer, || {
                resolve_definition_batch_with_source(
                    analyzer,
                    vec![DefinitionLookupRequest {
                        file: file.clone(),
                        line: None,
                        column: None,
                        start_byte: Some(start),
                        end_byte: Some(start + name.len()),
                    }],
                    file.clone(),
                    Arc::from(source),
                )
            });
            assert_eq!(
                answer[0].status,
                DefinitionLookupStatus::Resolved,
                "{answer:#?}"
            );
            assert_eq!(answer[0].definitions[0].terminal_name(), name);
            (
                format!("{answer:?}"),
                format!("{:?}", reads.keys()),
                reads.channels(),
            )
        };
    lookup(&disk, source, "Item");
    let changed = source.replace("Item", "Other");
    let overlay = Arc::new(OverlayProject::new(project.project_dyn()));
    assert!(overlay.set(file.abs_path(), changed.clone()));
    let live = disk.clone_with_project(Arc::new(overlay.snapshot()) as Arc<dyn Project>);
    set_macro_frontier_cache_disabled_for_test(true);
    let cold = lookup(&live, &changed, "Other");
    set_macro_frontier_cache_disabled_for_test(false);
    take_macro_frontier_cache_counts_for_test();
    assert_eq!(lookup(&live, &changed, "Other"), cold);
    assert_eq!(lookup(&live, &changed, "Other"), cold);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        0,
        "a transient source never reads or seeds a warm front"
    );
}

struct MacroBoundaryReads<'a> {
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    before: Box<dyn Fn() + Send + Sync + 'a>,
    after: Box<dyn Fn() + Send + Sync + 'a>,
    reusable: bool,
}
impl brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedMacroFrontierReads
    for MacroBoundaryReads<'_>
{
    fn capture(&self, active_model_set_hash: Option<&str>, prepare: &mut dyn FnMut() -> brokk_bifrost_analysis::analyzer::store::Result<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionStageOutcome>) -> (brokk_bifrost_analysis::analyzer::store::Result<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionStageOutcome>, Box<dyn std::any::Any + Send + Sync>){
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedMacroFrontierReads;
        (self.before)();
        let result =
            SelectedMacroFrontierReads::capture(&self.analyzer, active_model_set_hash, prepare);
        (self.after)();
        result
    }
    fn replay(&self, receipt: &(dyn std::any::Any + Send + Sync)) {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedMacroFrontierReads::replay(&self.analyzer,receipt);
    }
    fn receipt_bytes(&self, receipt: &(dyn std::any::Any + Send + Sync)) -> usize {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedMacroFrontierReads::receipt_bytes(&self.analyzer,receipt)
    }
    fn receipt_is_reusable(
        &self,
        receipt: &(dyn std::any::Any + Send + Sync),
        active_model_set_hash: Option<&str>,
    ) -> bool {
        self.reusable && brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedMacroFrontierReads::receipt_is_reusable(&self.analyzer,receipt, active_model_set_hash)
    }
    fn policy_unit_label(&self) -> Option<String> {
        None
    }
}

struct MacroGenerationProject {
    delegate: Arc<dyn Project>,
    epoch: Arc<std::sync::atomic::AtomicU64>,
}
impl Project for MacroGenerationProject {
    fn root(&self) -> &Path {
        self.delegate.root()
    }
    fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
        self.delegate.analyzer_languages()
    }
    fn all_files(
        &self,
    ) -> std::io::Result<std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::ProjectFile>>
    {
        self.delegate.all_files()
    }
    fn analyzable_files(
        &self,
        language: Language,
    ) -> std::io::Result<std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::ProjectFile>>
    {
        self.delegate.analyzable_files(language)
    }
    fn file_by_rel_path(
        &self,
        path: &Path,
    ) -> Option<brokk_bifrost_core::analyzer::model::ProjectFile> {
        self.delegate.file_by_rel_path(path)
    }
    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        self.delegate.ignore_rules_digest()
    }
    fn analysis_generation(&self) -> u64 {
        self.epoch.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[test]
fn macro_front_terminal_states_precede_optional_receipt_admission() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };
    for scenario in [
        "cancel_in_builder",
        "cancel_after_ready",
        "generation_after_ready",
    ] {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml","[package]\nname=\"front_terminal\"\nversion=\"0.1.0\"\nedition=\"2024\"\n")
            .file("src/lib.rs", "macro_rules! identity { ($v:expr) => {$v}; } pub struct Item; pub fn f() { let _ = identity!(Item); }").build();
        let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let project = Arc::new(MacroGenerationProject {
            delegate: fixture.project_dyn(),
            epoch: epoch.clone(),
        });
        let rust = RustAnalyzer::new(project);
        let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
        let cancellation = CancellationToken::new();
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture opens")
        };
        let before_cancel = cancellation.clone();
        let after_cancel = cancellation.clone();
        let operation = (*operation).with_macro_frontier_reads(Box::new(MacroBoundaryReads {
            analyzer,
            before: Box::new(move || {
                if scenario == "cancel_in_builder" {
                    before_cancel.cancel();
                }
            }),
            after: Box::new(move || {
                if scenario == "cancel_after_ready" {
                    after_cancel.cancel();
                }
                if scenario == "generation_after_ready" {
                    epoch.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }),
            reusable: false,
        }));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        take_macro_frontier_cache_counts_for_test();
        let result = operation
            .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
            .unwrap();
        if scenario == "generation_after_ready" {
            assert!(matches!(result, SelectedResolutionStageOutcome::Stale(_)));
        } else {
            assert!(matches!(result, SelectedResolutionStageOutcome::Cancelled));
        }
        assert_eq!(take_macro_frontier_cache_counts_for_test().0, 0);
    }
}

#[test]
fn macro_front_owned_publication_is_ready_then_retains_the_second_build() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"front_publication\"\nversion=\"0.1.0\"\nedition=\"2024\"\n")
        .file("src/defs.rs", "macro_rules! dispatch { ($($path:ident)::* ($dt:expr) ($($args:expr),*)) => {{ match $dt { 0 => $($path)::*::<i8>($($args),*), _ => $($path)::*::<i16>($($args),*), } }}; }")
        .file("src/lib.rs", "#[macro_use] mod defs; pub struct Tensor; impl Tensor { pub fn datum_type(&self) -> u8 {0} } pub fn permute<T>(_dt:u8,_t:&Tensor) {} pub fn caller(t:&Tensor) { let _x = dispatch!(permute(t.datum_type())(t)); }")
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture opens")
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    let prepare=|operation:&brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperation<'_, '_>| {
        assert!(matches!(operation.prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")],&cancellation).unwrap(),SelectedResolutionStageOutcome::Ready));
        operation.observe_macro_retention_result(true);
        operation.macro_front_state_digest_for_test().unwrap()
    };
    let first = open();
    let before = first.macro_front_data_version_for_test().unwrap();
    let cold = prepare(&first);
    assert_eq!(brokk_bifrost_analysis::analyzer::store::resolution_operation::macro_front_last_reason_for_test(), Some("unretained_data_version_advanced_during_build"));
    let after = first.macro_front_data_version_for_test().unwrap();
    assert_ne!(
        before, after,
        "the builder publishes its own immutable capsule"
    );
    drop(first);
    take_macro_frontier_cache_counts_for_test();
    let second = open();
    assert_eq!(prepare(&second), cold);
    drop(second);
    let (hits, builds) = take_macro_frontier_cache_counts_for_test();
    assert_eq!(hits, 0);
    assert_eq!(builds, 1);
    let third = open();
    assert_eq!(prepare(&third), cold);
    assert_eq!(
        take_macro_frontier_cache_counts_for_test().0,
        1,
        "the second build was retained"
    );
}

#[test]
#[hardwon(
    "#13540: contextual generic results accepted a trait-object coercion destination as the source type"
)]
fn expected_result_witness_guard_cannot_be_bypassed_by_callable_or_impl_results() {
    for definition in [
        "pub fn make<W: Shape>() -> W { loop {} }",
        "pub struct Wrapper<W>(W); impl<W: Shape> Wrapper<W> { pub fn make() -> W { loop {} } }",
    ] {
        let callee = if definition.contains("Wrapper") {
            "Wrapper::make()"
        } else {
            "make()"
        };
        for (annotation, expected) in [
            ("&dyn Shape", None),
            ("Box<dyn Shape>", None),
            ("Square", Some("Square")),
            ("SquareAlias", Some("Square")),
            ("U", Some("U")),
            ("Erased", None),
        ] {
            let source = format!(
                "pub trait Shape {{}} pub struct Square; impl Shape for Square {{}} pub type SquareAlias = Square; pub type Erased = &'static dyn Shape; pub union U {{ pub value: u32 }} impl Shape for U {{}} {definition} pub fn caller() {{ let value: {annotation} = {callee}; }}"
            );
            let outcome = complete_type(run_type(
                &source,
                "make",
                ReceiverAnalysisBudget::default(),
                None,
            ));
            if let Some(expected) = expected {
                assert_eq!(
                    outcome.status,
                    TypeLookupStatus::Resolved,
                    "{source}: {outcome:#?}"
                );
                assert!(
                    outcome
                        .types
                        .iter()
                        .any(|ty| ty.fqn.rsplit('.').next() == Some(expected)),
                    "{outcome:#?}"
                );
            } else {
                assert_eq!(
                    outcome.status,
                    TypeLookupStatus::Incomplete,
                    "bypassed expected-result guard: {source}: {outcome:#?}"
                );
            }
        }
    }
}

#[test]
#[hardwon(
    "#14209: an attribute macro in the module made a call under an explicitly imported external type an incomplete lookup, which kept a model-bound call inconclusive"
)]
fn explicit_external_import_decides_route_head_under_attribute_frontier() {
    let manifest = "[package]\nname = \"plugin_host\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ntokio = \"1\"\ntokio-tar = \"0.3\"\n";
    let call = "pub fn install(upload: u8) { let _ = Archive::new(upload); }";
    // An item an expansion adds to the importing module cannot take the
    // imported name. One added to an enclosing block, or to a module that
    // sees the name through a glob, can.
    let cases = [
        (
            "module attribute",
            format!("use tokio_tar::Archive;\n{call}\n#[tokio::main]\nasync fn main() {{}}\n"),
            DefinitionLookupStatus::UnresolvableImportBoundary,
        ),
        (
            "block attribute",
            "use tokio_tar::Archive;\npub fn install(upload: u8) { #[tokio::main]\nasync fn helper() {}\n let _ = Archive::new(upload); }\n".to_owned(),
            DefinitionLookupStatus::Incomplete,
        ),
        (
            "attributed import",
            format!("#[cfg_attr(unix, path_attr)]\nuse tokio_tar::Archive;\n{call}\n#[tokio::main]\nasync fn main() {{}}\n"),
            DefinitionLookupStatus::Incomplete,
        ),
        (
            "glob import",
            format!("use tokio_tar::*;\n{call}\n#[tokio::main]\nasync fn main() {{}}\n"),
            DefinitionLookupStatus::Incomplete,
        ),
        (
            "glob of the importing module",
            format!("use tokio_tar::Archive;\nmod inner {{ use super::*; #[tokio::main]\nasync fn helper() {{}}\n {call} }}\n"),
            DefinitionLookupStatus::Incomplete,
        ),
    ];
    for (label, source, expected) in cases {
        let files = [("Cargo.toml", manifest), ("src/main.rs", source.as_str())];
        for name in ["Archive", "new"] {
            let outcome =
                definition_in_workspace(&files, "src/main.rs", "Archive::new(upload)", name);
            assert_eq!(outcome.status, expected, "{label}, {name}: {outcome:#?}");
        }
    }
}

#[test]
#[hardwon(
    "#10741: rejected macro-front restore left staged macro head bridges without prepared_files"
)]
fn macro_front_rejected_restore_rolls_back_stage_and_latches_stale() {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
        SelectedResolutionStageOutcome, SelectedRustCallerReferenceOutcome,
        macro_front_last_reason_for_test, set_after_macro_restore_hook_for_test,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
        SelectedResolutionStale, set_force_selection_fingerprint_mismatch_for_test,
    };

    let defs = "macro_rules! dispatch { ($($path:ident)::* ($dt:expr) ($($args:expr),*)) => {{ match $dt { 0 => $($path)::*::<i8>($($args),*), _ => $($path)::*::<i16>($($args),*), } }}; }\n";
    let source = "#[macro_use] mod defs;\npub struct Tensor;\nimpl Tensor { pub fn datum_type(&self) -> u8 { 0 } }\npub fn permute<T>(_dt: u8, _t: &Tensor) {}\npub fn caller(t: &Tensor) { let _x = dispatch!(permute(t.datum_type())(t)); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t10741_restore\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/defs.rs", defs)
        .file("src/lib.rs", source)
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture opens");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    // First open publishes the immutable capsule (advancing data_version);
    // second open retains the pristine macro front in RetainedMacroFrontier.
    for _ in 0..2 {
        let operation = open();
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(
                    &[Path::new("src/lib.rs")],
                    &cancellation
                )
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        operation.observe_macro_retention_result(true);
    }

    let mut operation = open();
    let pristine = operation.macro_front_state_digest_for_test().unwrap();
    struct ResetRestoreHook;
    impl Drop for ResetRestoreHook {
        fn drop(&mut self) {
            set_after_macro_restore_hook_for_test(None);
        }
    }
    let _reset_restore = ResetRestoreHook;
    let store = Arc::clone(rust.analyzer_store());
    set_after_macro_restore_hook_for_test(Some(Box::new(move || {
        store.advance_data_version_for_test();
    })));
    struct ResetSelectionMismatch;
    impl Drop for ResetSelectionMismatch {
        fn drop(&mut self) {
            set_force_selection_fingerprint_mismatch_for_test(false);
        }
    }
    let _reset_mismatch = ResetSelectionMismatch;
    // A real selection change is what rejects a restored front; the data
    // version alone is a drift probe.
    set_force_selection_fingerprint_mismatch_for_test(true);
    let first = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    drop(_reset_restore);
    assert!(matches!(
        first,
        SelectedResolutionStageOutcome::Stale(SelectedResolutionStale::MountInventoryChanged)
    ));
    assert_eq!(
        macro_front_last_reason_for_test(),
        Some("restore_data_version_changed")
    );
    assert_eq!(
        operation
            .macro_stage_producer_and_path_counts_for_test()
            .unwrap(),
        (0, 0),
        "rejected retention restore must roll back all restored stage rows"
    );
    assert_eq!(
        operation.macro_front_state_digest_for_test().unwrap(),
        pristine,
        "rejected retention restore must leave stage and ready bookkeeping clean"
    );

    // Reusing the same operation after Stale must return Stale immediately
    // rather than panicking on duplicate macro head checkpoints.
    let second = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    assert!(matches!(
        second,
        SelectedResolutionStageOutcome::Stale(SelectedResolutionStale::MountInventoryChanged)
    ));

    let item_start = source.rfind("permute").unwrap();
    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        "src/lib.rs",
        item_start,
        item_start + "permute".len(),
    );
    let mut context_metrics = SelectedResolutionContextMetrics;
    let mut point_metrics = ResolutionBatchMetrics::default();
    let bounded = operation
        .resolve_rust_reference_for_caller_bounded(
            Path::new("src/lib.rs"),
            &locator,
            ReceiverAnalysisBudget::default(),
            &cancellation,
            &mut context_metrics,
            &mut point_metrics,
        )
        .unwrap();
    assert!(matches!(
        bounded,
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::MountInventoryChanged
                )
            ),
            ..
        }
    ));
}

#[test]
#[hardwon(
    "#15515: a publication that only advances main.data_version must not reject a certified macro front"
)]
fn macro_front_restore_tolerates_unrelated_data_version_advance() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, set_after_macro_restore_hook_for_test,
    };

    let defs = "macro_rules! dispatch { ($($path:ident)::* ($dt:expr) ($($args:expr),*)) => {{ match $dt { 0 => $($path)::*::<i8>($($args),*), _ => $($path)::*::<i16>($($args),*), } }}; }\n";
    let source = "#[macro_use] mod defs;\npub struct Tensor;\nimpl Tensor { pub fn datum_type(&self) -> u8 { 0 } }\npub fn permute<T>(_dt: u8, _t: &Tensor) {}\npub fn caller(t: &Tensor) { let _x = dispatch!(permute(t.datum_type())(t)); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t15515_restore\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/defs.rs", defs)
        .file("src/lib.rs", source)
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture opens");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    // First open publishes the immutable capsule (advancing data_version);
    // second open retains the pristine macro front in RetainedMacroFrontier.
    for _ in 0..2 {
        let operation = open();
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(
                    &[Path::new("src/lib.rs")],
                    &cancellation
                )
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        operation.observe_macro_retention_result(true);
    }

    // A retained hit restores the front with no drift. This is the state the
    // unrelated publication must leave intact.
    let reference = open();
    assert!(matches!(
        reference
            .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
    let restored = reference.macro_front_state_digest_for_test().unwrap();
    drop(reference);

    let operation = open();
    struct ResetRestoreHook;
    impl Drop for ResetRestoreHook {
        fn drop(&mut self) {
            set_after_macro_restore_hook_for_test(None);
        }
    }
    let _reset_restore = ResetRestoreHook;
    let store = Arc::clone(rust.analyzer_store());
    set_after_macro_restore_hook_for_test(Some(Box::new(move || {
        store.advance_data_version_for_test();
    })));
    let advanced = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    drop(_reset_restore);
    assert!(
        matches!(advanced, SelectedResolutionStageOutcome::Ready),
        "an unrelated data-version advance must not reject the restored front"
    );
    assert_eq!(
        operation.macro_front_state_digest_for_test().unwrap(),
        restored,
        "the benign advance must keep the restored frontier state"
    );

    // The operation is not latched stale: it still answers on the same front.
    assert!(matches!(
        operation
            .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
}

#[test]
#[hardwon("#10741: mid-overlay cancellation left staged macro head bridges without prepared_files")]
fn cancelled_macro_overlay_rolls_back_partial_stage_for_reuse() {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
        SelectedResolutionStageOutcome, SelectedRustCallerReferenceOutcome,
        set_after_macro_head_admit_hook_for_test,
    };

    let defs = "macro_rules! dispatch { ($($path:ident)::* ($dt:expr) ($($args:expr),*)) => {{ match $dt { 0 => $($path)::*::<i8>($($args),*), _ => $($path)::*::<i16>($($args),*), } }}; }\n";
    let src_a = "pub struct TensorA;\nimpl TensorA { pub fn datum_type(&self) -> u8 { 0 } }\npub fn permute_a<T>(_dt: u8, _t: &TensorA) {}\npub fn fa(t: &TensorA) { let _x = dispatch!(permute_a(t.datum_type())(t)); }\n";
    let src_b = "pub struct TensorB;\nimpl TensorB { pub fn datum_type(&self) -> u8 { 0 } }\npub fn permute_b<T>(_dt: u8, _t: &TensorB) {}\npub fn fb(t: &TensorB) { let _x = dispatch!(permute_b(t.datum_type())(t)); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t10741_cancel\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/defs.rs", defs)
        .file(
            "src/lib.rs",
            "#[macro_use] mod defs; pub mod a; pub mod b;\n",
        )
        .file("src/a.rs", src_a)
        .file("src/b.rs", src_b)
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let open_cancel = CancellationToken::new();
    let report = rust.open_selected_rust_operation(&open_cancel);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap() else {
        panic!("fixture opens");
    };
    let mut operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
    assert!(operation.ensure_selected_rust_inputs(&open_cancel).unwrap());

    // Cancel immediately after src/a.rs admits its macro head pair, before
    // src/b.rs completes. Without atomic rollback, src/a.rs's staged bridge
    // remains in temp.selected_resolution_stage_paths while prepared_files
    // stays empty, causing the next call on the same operation to panic.
    struct ResetHeadAdmitHook;
    impl Drop for ResetHeadAdmitHook {
        fn drop(&mut self) {
            set_after_macro_head_admit_hook_for_test(None);
        }
    }
    let _reset_admit = ResetHeadAdmitHook;
    let first_cancel = CancellationToken::new();
    let trigger_cancel = first_cancel.clone();
    set_after_macro_head_admit_hook_for_test(Some(Box::new(move || {
        trigger_cancel.cancel();
    })));
    let cancelled = operation
        .prepare_selected_macro_frontiers_for_files(
            &[Path::new("src/a.rs"), Path::new("src/b.rs")],
            &first_cancel,
        )
        .unwrap();
    drop(_reset_admit);
    assert!(matches!(
        cancelled,
        SelectedResolutionStageOutcome::Cancelled
    ));
    assert_eq!(
        operation
            .macro_stage_producer_and_path_counts_for_test()
            .unwrap(),
        (0, 0),
        "cancelled overlay transition must roll back all partial stage rows"
    );

    // Reusing the same operation with a fresh token must succeed cleanly.
    let second_cancel = CancellationToken::new();
    let ready = operation
        .prepare_selected_macro_frontiers_for_files(
            &[Path::new("src/a.rs"), Path::new("src/b.rs")],
            &second_cancel,
        )
        .unwrap();
    assert!(matches!(ready, SelectedResolutionStageOutcome::Ready));

    let a_start = src_a.rfind("permute_a").unwrap();
    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        "src/a.rs",
        a_start,
        a_start + "permute_a".len(),
    );
    let mut context_metrics = SelectedResolutionContextMetrics;
    let mut point_metrics = ResolutionBatchMetrics::default();
    let resolved = operation
        .resolve_rust_reference_for_caller_bounded(
            Path::new("src/a.rs"),
            &locator,
            ReceiverAnalysisBudget::default(),
            &second_cancel,
            &mut context_metrics,
            &mut point_metrics,
        )
        .unwrap();
    assert!(matches!(
        resolved,
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Native(_)
            ),
            ..
        }
    ));
}

#[test]
#[hardwon(
    "#10741: reusing a SelectedResolutionOperation after Stale must return Stale on every entry point"
)]
fn post_stale_selected_operation_returns_stale_without_running_again() {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
        SelectedResolutionStageOutcome, SelectedRustCallerReferenceOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionStale;

    let source = "macro_rules! identity { ($v:expr) => { $v }; }\npub struct Item;\npub fn f() { let _ = identity!(Item); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t10741_stale\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let project = Arc::new(MacroGenerationProject {
        delegate: fixture.project_dyn(),
        epoch: epoch.clone(),
    });
    let rust = RustAnalyzer::new(project);
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let report = rust.open_selected_rust_operation(&cancellation);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap() else {
        panic!("fixture opens");
    };
    let mut operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
    assert!(
        operation
            .ensure_selected_rust_inputs(&cancellation)
            .unwrap()
    );

    // Advance analysis generation to make this operation stale, then restore
    // epoch back to 0 to prove later calls return the latched terminal Stale
    // rather than re-running against the poisoned operation.
    epoch.store(1, std::sync::atomic::Ordering::Relaxed);
    let first = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    assert!(matches!(
        first,
        SelectedResolutionStageOutcome::Stale(
            SelectedResolutionStale::TransientAnalysisGeneration {
                expected: 0,
                actual: 1
            }
        )
    ));
    epoch.store(0, std::sync::atomic::Ordering::Relaxed);

    let second = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    assert!(matches!(
        second,
        SelectedResolutionStageOutcome::Stale(
            SelectedResolutionStale::TransientAnalysisGeneration {
                expected: 0,
                actual: 1
            }
        )
    ));

    let item_start = source.rfind("Item").unwrap();
    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        "src/lib.rs",
        item_start,
        item_start + "Item".len(),
    );
    let mut context_metrics = SelectedResolutionContextMetrics;
    let mut point_metrics = ResolutionBatchMetrics::default();
    let single = operation
        .resolve_rust_reference_for_caller_bounded(
            Path::new("src/lib.rs"),
            &locator,
            ReceiverAnalysisBudget::default(),
            &cancellation,
            &mut context_metrics,
            &mut point_metrics,
        )
        .unwrap();
    assert!(matches!(
        single,
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::TransientAnalysisGeneration {
                        expected: 0,
                        actual: 1
                    }
                )
            ),
            ..
        }
    ));

    let batch = operation
        .resolve_rust_references_for_caller_bounded_per_locator(
            Path::new("src/lib.rs"),
            &[&locator],
            ReceiverAnalysisBudget::default(),
            &cancellation,
        )
        .unwrap();
    assert_eq!(batch.len(), 1);
    assert!(matches!(
        batch[0],
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::TransientAnalysisGeneration {
                        expected: 0,
                        actual: 1
                    }
                )
            ),
            ..
        }
    ));

    // Even with a cancelled token, bounded wrappers must preserve the latched
    // Stale verdict rather than letting ResolutionSession::finish replace it
    // with BoundedResolution::Cancelled.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let mut cancelled_context_metrics = SelectedResolutionContextMetrics;
    let mut cancelled_point_metrics = ResolutionBatchMetrics::default();
    let single_cancelled = operation
        .resolve_rust_reference_for_caller_bounded(
            Path::new("src/lib.rs"),
            &locator,
            ReceiverAnalysisBudget::default(),
            &cancelled,
            &mut cancelled_context_metrics,
            &mut cancelled_point_metrics,
        )
        .unwrap();
    assert!(matches!(
        single_cancelled,
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::TransientAnalysisGeneration {
                        expected: 0,
                        actual: 1
                    }
                )
            ),
            ..
        }
    ));
    let batch_cancelled = operation
        .resolve_rust_references_for_caller_bounded_per_locator(
            Path::new("src/lib.rs"),
            &[&locator],
            ReceiverAnalysisBudget::default(),
            &cancelled,
        )
        .unwrap();
    assert_eq!(batch_cancelled.len(), 1);
    assert!(matches!(
        batch_cancelled[0],
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::TransientAnalysisGeneration {
                        expected: 0,
                        actual: 1
                    }
                )
            ),
            ..
        }
    ));
    // The generic (language-neutral) bounded queries share the same latch:
    // no site lookup runs and a cancelled token does not replace Stale.
    let declaration_cancelled = operation
        .resolve_source_declaration_candidate_bounded(
            &locator,
            ReceiverAnalysisBudget::default(),
            &cancelled,
        )
        .unwrap();
    assert!(matches!(
        declaration_cancelled,
        BoundedResolution::Complete {
            value: SelectedResolutionOperationOutcome::Stale(
                SelectedResolutionStale::TransientAnalysisGeneration {
                    expected: 0,
                    actual: 1
                }
            ),
            ..
        }
    ));
}

#[test]
#[hardwon(
    "#10741: a crate stage lost after a committed macro transition left the frontier marked prepared"
)]
fn lost_crate_stage_after_committed_macro_frontier_returns_stale() {
    use brokk_bifrost_analysis::analyzer::resolution::ResolutionBatchMetrics;
    use brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
        SelectedResolutionStageOutcome, SelectedRustCallerReferenceOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionStale;

    let source = "macro_rules! identity { ($v:expr) => { $v }; }\npub struct Item;\npub fn f() { let _ = identity!(Item); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t10741_lost\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let report = rust.open_selected_rust_operation(&cancellation);
    let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap() else {
        panic!("fixture opens");
    };
    let mut operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
    assert!(
        operation
            .ensure_selected_rust_inputs(&cancellation)
            .unwrap()
    );
    let caller = Path::new("src/lib.rs");
    let prepared = operation
        .prepare_selected_macro_frontiers_for_files(&[caller], &cancellation)
        .unwrap();
    assert!(matches!(prepared, SelectedResolutionStageOutcome::Ready));
    assert!(
        operation
            .macro_stage_producer_and_path_counts_for_test()
            .unwrap()
            .0
            > 0,
        "the committed transition staged macro rows"
    );

    // The enclosing crate stage is rolled back after the macro transition
    // committed. The frontier is still listed as checked, so without the loss
    // check a retry with a fresh token would answer Ready from missing rows.
    operation.mark_stage_transaction_lost_for_test();
    let fresh = CancellationToken::new();
    let retried = operation
        .prepare_selected_macro_frontiers_for_files(&[caller], &fresh)
        .unwrap();
    assert!(matches!(
        retried,
        SelectedResolutionStageOutcome::Stale(SelectedResolutionStale::MountInventoryChanged)
    ));
    let item_start = source.rfind("Item").unwrap();
    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        "src/lib.rs",
        item_start,
        item_start + "Item".len(),
    );
    let resolved = operation
        .resolve_rust_reference_for_caller_bounded(
            caller,
            &locator,
            ReceiverAnalysisBudget::default(),
            &fresh,
            &mut SelectedResolutionContextMetrics,
            &mut ResolutionBatchMetrics::default(),
        )
        .unwrap();
    assert!(matches!(
        resolved,
        BoundedResolution::Complete {
            value: SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Stale(
                    SelectedResolutionStale::MountInventoryChanged
                )
            ),
            ..
        }
    ));
}

#[test]
#[hardwon(
    "#10741: duplicate and unnormalized caller paths must deduplicate before preparing macro overlays"
)]
fn macro_overlay_normalizes_and_deduplicates_duplicate_file_paths() {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };

    let source = "macro_rules! identity { ($v:expr) => { $v }; }\npub struct Item;\npub fn f() { let _ = identity!(Item); }\n";
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"t10741_dedup\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let rust = RustAnalyzer::new(fixture.project_dyn());
    let analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer = &rust;
    let cancellation = CancellationToken::new();
    let open = || {
        let report = rust.open_selected_rust_operation(&cancellation);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = report.outcome.unwrap()
        else {
            panic!("fixture opens");
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        operation
    };
    let operation = open();
    let _ = take_macro_frontier_cache_counts_for_test();
    // Requesting only "./src/lib.rs" must still stage the macro overlay for
    // "src/lib.rs" (not miss the mount lookup) and populate canonical sets.
    let outcome = operation
        .prepare_selected_macro_frontiers_for_files(
            &[Path::new("./src/lib.rs"), Path::new("src/lib.rs")],
            &cancellation,
        )
        .unwrap();
    assert!(matches!(outcome, SelectedResolutionStageOutcome::Ready));
    assert!(
        operation
            .macro_stage_producer_and_path_counts_for_test()
            .unwrap()
            .0
            > 0,
        "canonicalized ./src/lib.rs must stage macro rows"
    );
    assert_eq!(take_macro_frontier_cache_counts_for_test().1, 1);
    // A subsequent request with canonical "src/lib.rs" must hit the
    // normalized checked_macro_frontier_files set with zero new preparations.
    let again = operation
        .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
        .unwrap();
    assert!(matches!(again, SelectedResolutionStageOutcome::Ready));
    assert_eq!(take_macro_frontier_cache_counts_for_test().1, 0);
    operation.observe_macro_retention_result(true);
    drop(operation);

    // Retained front captured from "./src/lib.rs" must hit for "src/lib.rs"
    // and populate checked_macro_frontier_files with the normalized path.
    let _ = take_macro_frontier_cache_counts_for_test();
    let second = open();
    assert!(matches!(
        second
            .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
    assert_eq!(take_macro_frontier_cache_counts_for_test().0, 1);
    assert!(matches!(
        second
            .prepare_selected_macro_frontiers_for_files(&[Path::new("src/lib.rs")], &cancellation)
            .unwrap(),
        SelectedResolutionStageOutcome::Ready
    ));
    assert_eq!(take_macro_frontier_cache_counts_for_test().1, 0);
}
