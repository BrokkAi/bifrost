#![cfg(all(feature = "test-support", target_os = "linux"))]

use brokk_bifrost_analysis::analyzer::parser_language_for_dialect;
use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, high_water_bytes, reset_high_water,
};
use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_tree_preorder};
use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
use brokk_bifrost_language_registry as _;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

#[derive(Default)]
struct Owner {
    live: usize,
    peak: usize,
}
impl StructuralAdmission for Owner {
    fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        self.live = self.live.checked_add(bytes).ok_or(MemoryBudgetExceeded {
            scope: MemoryBudgetScope::Request,
            attempted_bytes: bytes,
            live_bytes: self.live,
            capacity_bytes: usize::MAX,
        })?;
        self.peak = self.peak.max(self.live);
        Ok(())
    }
    fn release(&mut self, bytes: usize) {
        self.live -= bytes;
    }
}

#[test]
fn decoded_literal_reservations_cover_producer_allocations() {
    let text = "x".repeat(512);
    let cases: Vec<(Language, &dyn StructuralSpec, String, &str)> = vec![
        (
            Language::Cpp,
            &brokk_bifrost_cpp::structural::CPP_STRUCTURAL_SPEC,
            format!("const char *x = \"{text}\";"),
            "string_literal",
        ),
        (
            Language::CSharp,
            &brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC,
            format!("class C {{ string x = \"{text}\"; }}"),
            "string_literal",
        ),
        (
            Language::Java,
            &brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC,
            format!("class C {{ String x = \"{text}\"; }}"),
            "string_literal",
        ),
        (
            Language::TypeScript,
            &brokk_bifrost_js_ts::structural::TYPESCRIPT_STRUCTURAL_SPEC,
            format!("const x = \"{text}\";"),
            "string",
        ),
        (
            Language::Php,
            &brokk_bifrost_php::structural::PHP_STRUCTURAL_SPEC,
            format!("<?php $x = '{text}';"),
            "string",
        ),
        (
            Language::Python,
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            format!("x = \"{text}\" \"{text}\""),
            "concatenated_string",
        ),
        (
            Language::Ruby,
            &brokk_bifrost_ruby::structural::RUBY_STRUCTURAL_SPEC,
            format!("x = \"{text}\""),
            "string",
        ),
        (
            Language::Rust,
            &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC,
            format!("fn f() {{ let x = \"{text}\"; }}"),
            "string_literal",
        ),
    ];
    for (language, spec, source, kind) in cases {
        let grammar = parser_language_for_dialect(LanguageDialect::Standard(language)).unwrap();
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error(), "{language:?}");
        let mut selected = None;
        walk_tree_preorder(tree.root_node(), true, |node| {
            if node.kind() == kind && selected.is_none() {
                selected = Some(node);
            }
            WalkControl::Continue
        });
        let selected = selected.expect("literal fixture selected");
        let mut owner = Owner::default();
        let (usable_before, jemalloc_before) = reset_high_water();
        let value = spec
            .try_string_literal_value(selected, &source, Some(&mut owner))
            .unwrap()
            .unwrap();
        let (usable_peak, jemalloc_peak) = high_water_bytes();
        let usable = usable_peak - usable_before;
        let jemalloc = jemalloc_peak - jemalloc_before;
        assert!(!value.is_empty());
        assert!(usable >= 0 && jemalloc >= 0);
        assert!(
            usable as usize <= owner.peak,
            "{language:?} usable={usable} reserved={}",
            owner.peak
        );
        assert!(
            jemalloc as usize <= owner.peak,
            "{language:?} jemalloc={jemalloc} reserved={}",
            owner.peak
        );
        println!(
            "{language:?}: usable={usable} jemalloc={jemalloc} reservation_peak={} retained={}",
            owner.peak, owner.live
        );
        let retained = vec_bytes::<u8>(value.capacity()).unwrap();
        assert_eq!(owner.live, retained);
        drop(value);
        owner.release(retained);
        assert_eq!(owner.live, 0);
    }
    let mut source = String::new();
    for index in 0..600 {
        use std::fmt::Write;
        writeln!(&mut source, "#define FUNCTION_{index}(x) (x)").unwrap();
    }
    let grammar = parser_language_for_dialect(LanguageDialect::Standard(Language::Cpp)).unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&grammar).unwrap();
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut owner = Owner::default();
    let (usable_before, jemalloc_before) = reset_high_water();
    let (usable, jemalloc) = {
        let mut frame =
            brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(&mut owner);
        let context = brokk_bifrost_cpp::structural::CPP_STRUCTURAL_SPEC
            .call_site_context_limited_with_admission(
                tree.root_node(),
                &source,
                usize::MAX,
                None,
                Some(&mut frame),
            )
            .unwrap();
        let (usable_peak, jemalloc_peak) = high_water_bytes();
        let usable = usable_peak - usable_before;
        let jemalloc = jemalloc_peak - jemalloc_before;
        assert!(context.is_macro_derived_callee("FUNCTION_599"));
        drop(context);
        (usable, jemalloc)
    };
    assert_eq!(owner.live, 0);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= owner.peak,
        "C++ context usable={usable} reserved={}",
        owner.peak
    );
    assert!(
        jemalloc as usize <= owner.peak,
        "C++ context jemalloc={jemalloc} reserved={}",
        owner.peak
    );
    println!(
        "C++ context: usable={usable} jemalloc={jemalloc} reservation_peak={}",
        owner.peak
    );
    let mut source = String::from("def f(p)\n");
    for index in 0..200 {
        use std::fmt::Write;
        writeln!(&mut source, "local_{index} = {index}").unwrap();
    }
    source.push_str("items.each do |arg|\n local_1 + arg + unknown_call\nend\nend\n");
    let unknown = source.find("unknown_call").unwrap();
    let grammar = parser_language_for_dialect(LanguageDialect::Standard(Language::Ruby)).unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&grammar).unwrap();
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut owner = Owner::default();
    let (usable_before, jemalloc_before) = reset_high_water();
    let (usable, jemalloc) = {
        let mut frame =
            brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(&mut owner);
        let context = brokk_bifrost_ruby::structural::RUBY_STRUCTURAL_SPEC
            .call_site_context_limited_with_admission(
                tree.root_node(),
                &source,
                usize::MAX,
                None,
                Some(&mut frame),
            )
            .unwrap();
        let (usable_peak, jemalloc_peak) = high_water_bytes();
        let usable = usable_peak - usable_before;
        let jemalloc = jemalloc_peak - jemalloc_before;
        assert!(context.is_identifier_call_at(unknown));
        drop(context);
        (usable, jemalloc)
    };
    assert_eq!(owner.live, 0);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= owner.peak,
        "Ruby context usable={usable} reserved={}",
        owner.peak
    );
    assert!(
        jemalloc as usize <= owner.peak,
        "Ruby context jemalloc={jemalloc} reserved={}",
        owner.peak
    );
    println!(
        "Ruby context: usable={usable} jemalloc={jemalloc} reservation_peak={}",
        owner.peak
    );
    let digits = "9".repeat(256);
    let numbers: Vec<(Language, &dyn StructuralSpec, String, &str)> = vec![
        (
            Language::CSharp,
            &brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC,
            format!("class C {{ int x = {digits}; }}"),
            "integer_literal",
        ),
        (
            Language::TypeScript,
            &brokk_bifrost_js_ts::structural::TYPESCRIPT_STRUCTURAL_SPEC,
            format!("const x = {digits};"),
            "number",
        ),
        (
            Language::Php,
            &brokk_bifrost_php::structural::PHP_STRUCTURAL_SPEC,
            format!("<?php $x = {digits};"),
            "integer",
        ),
        (
            Language::Python,
            &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
            format!("x = {digits}"),
            "integer",
        ),
        (
            Language::Ruby,
            &brokk_bifrost_ruby::structural::RUBY_STRUCTURAL_SPEC,
            format!("x = {digits}"),
            "integer",
        ),
    ];
    struct Refuse;
    impl StructuralAdmission for Refuse {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            Err(MemoryBudgetExceeded {
                scope: MemoryBudgetScope::Request,
                attempted_bytes: bytes,
                live_bytes: 0,
                capacity_bytes: 0,
            })
        }
        fn release(&mut self, bytes: usize) {
            assert_eq!(bytes, 0);
        }
    }
    for (language, spec, source, kind) in numbers {
        let grammar = parser_language_for_dialect(LanguageDialect::Standard(language)).unwrap();
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error(), "{language:?}");
        let mut selected = None;
        walk_tree_preorder(tree.root_node(), true, |node| {
            if node.kind() == kind && selected.is_none() {
                selected = Some(node);
            }
            WalkControl::Continue
        });
        let selected = selected.expect("integer fixture selected");
        assert!(
            spec.try_integer_literal_value(selected, &source, Some(&mut Refuse))
                .is_err()
        );
        let mut owner = Owner::default();
        let (usable_before, jemalloc_before) = reset_high_water();
        let value = spec
            .try_integer_literal_value(selected, &source, Some(&mut owner))
            .unwrap()
            .unwrap();
        let (usable_peak, jemalloc_peak) = high_water_bytes();
        let usable = usable_peak - usable_before;
        let jemalloc = jemalloc_peak - jemalloc_before;
        let decimal = value.decimal.as_ref().unwrap();
        assert_eq!(decimal, &digits);
        assert!(usable > 0 && jemalloc > 0);
        assert!(
            usable as usize <= owner.peak,
            "{language:?} integer usable={usable} reserved={}",
            owner.peak
        );
        assert!(
            jemalloc as usize <= owner.peak,
            "{language:?} integer jemalloc={jemalloc} reserved={}",
            owner.peak
        );
        println!(
            "{language:?} integer: usable={usable} jemalloc={jemalloc} reservation_peak={}",
            owner.peak
        );
        let retained = vec_bytes::<u8>(decimal.capacity()).unwrap();
        assert_eq!(owner.live, retained);
        drop(value);
        owner.release(retained);
        assert_eq!(owner.live, 0);
    }
    let mut source = String::from("fn f<F: ");
    for index in 0..64 {
        use std::fmt::Write;
        if index != 0 {
            source.push_str(" + ");
        }
        write!(&mut source, "module::Trait{index}").unwrap();
    }
    source.push_str(">(f: F) { let alias0 = f; ");
    for index in 1..64 {
        use std::fmt::Write;
        write!(&mut source, "let alias{index} = alias{}; ", index - 1).unwrap();
    }
    source.push_str("alias63(); }");
    let grammar = parser_language_for_dialect(LanguageDialect::Standard(Language::Rust)).unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&grammar).unwrap();
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut call = None;
    walk_tree_preorder(tree.root_node(), true, |node| {
        if node.kind() == "call_expression" {
            call = Some(node);
        }
        WalkControl::Continue
    });
    let mut owner = Owner::default();
    let (usable_before, jemalloc_before) = reset_high_water();
    let fact = brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC
        .callee_provenance(call.unwrap(), &source, &mut |_| Ok(()), Some(&mut owner))
        .unwrap()
        .unwrap();
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let usable = usable_peak - usable_before;
    let jemalloc = jemalloc_peak - jemalloc_before;
    assert_eq!(fact.bounds.len(), 64);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= owner.peak,
        "Rust callee usable={usable} reserved={}",
        owner.peak
    );
    assert!(
        jemalloc as usize <= owner.peak,
        "Rust callee jemalloc={jemalloc} reserved={}",
        owner.peak
    );
    println!(
        "Rust callee: usable={usable} jemalloc={jemalloc} reservation_peak={}",
        owner.peak
    );
    let retained = vec_bytes::<String>(fact.bounds.capacity()).unwrap()
        + fact
            .bounds
            .iter()
            .map(|path| vec_bytes::<u8>(path.capacity()).unwrap())
            .sum::<usize>();
    assert_eq!(owner.live, retained);
    drop(fact);
    owner.release(retained);
    assert_eq!(owner.live, 0);

    let mut source = String::from(
        "use dep::{A, nested::{B as Renamed, *}};\n#[cfg_attr(all(unix, any(feature = \"cli\", not(windows))), cfg_attr(unix, test))] fn check() {\n",
    );
    for index in 0..160 {
        use std::fmt::Write;
        writeln!(
            &mut source,
            "let local_{index} = {index}; local_{index}.abs();"
        )
        .unwrap();
    }
    source.push_str("}\n");
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut owner = Owner::default();
    let (usable_before, jemalloc_before) = reset_high_water();
    let (usable, jemalloc) = {
        let mut frame =
            brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(&mut owner);
        let context = brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC
            .call_site_context_limited_with_admission(
                tree.root_node(),
                &source,
                usize::MAX,
                None,
                Some(&mut frame),
            )
            .unwrap();
        let (usable_peak, jemalloc_peak) = high_water_bytes();
        let result = (usable_peak - usable_before, jemalloc_peak - jemalloc_before);
        drop(context);
        result
    };
    assert_eq!(owner.live, 0);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= owner.peak,
        "Rust context usable={usable} reserved={}",
        owner.peak
    );
    assert!(
        jemalloc as usize <= owner.peak,
        "Rust context jemalloc={jemalloc} reserved={}",
        owner.peak
    );
    println!(
        "Rust context: usable={usable} jemalloc={jemalloc} reservation_peak={}",
        owner.peak
    );

    let text = "x".repeat(512);
    let source = format!("D = {{\"{text}\" \"suffix\": 1, \"{text}suffix\": 2}}");
    let grammar = parser_language_for_dialect(LanguageDialect::Standard(Language::Python)).unwrap();
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&grammar).unwrap();
    let tree = parser.parse(&source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut pair = None;
    walk_tree_preorder(tree.root_node(), true, |node| {
        if node.kind() == "pair" {
            pair = Some(node);
        }
        WalkControl::Continue
    });
    let mut owner = Owner::default();
    let (usable_before, jemalloc_before) = reset_high_water();
    let result = brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC
        .try_duplicate_dictionary_key(pair.unwrap(), &source, Some(&mut owner))
        .unwrap();
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let usable = usable_peak - usable_before;
    let jemalloc = jemalloc_peak - jemalloc_before;
    assert_eq!(result, Some(true));
    assert_eq!(owner.live, 0);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= owner.peak,
        "Python duplicate key usable={usable} reserved={}",
        owner.peak
    );
    assert!(
        jemalloc as usize <= owner.peak,
        "Python duplicate key jemalloc={jemalloc} reserved={}",
        owner.peak
    );
    println!(
        "Python duplicate key: usable={usable} jemalloc={jemalloc} reservation_peak={}",
        owner.peak
    );
}
