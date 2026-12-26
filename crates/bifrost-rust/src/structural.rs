//! Rust structural spec for `query_code`.

use brokk_bifrost_core::analyzer::tree_walk::{has_ancestor_of_kinds, has_recovery_ancestor};

#[cfg(test)]
#[test]
fn callee_provenance_admission_covers_aliases_and_nested_bounds() {
    use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
    use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop;
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Budget {
        live: usize,
        peak: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit.saturating_sub(self.live) {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            self.peak = self.peak.max(self.live);
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let source = "fn f<F: std::ops::Fn(i32) + Send>(f: F) { let a = f; let b = a; b(1); }";
    let tree = parse_rust_tree_for_test(source).expect("valid Rust syntax");
    assert!(!tree.root_node().has_error());
    let mut call = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(tree.root_node(), true, |node| {
        if node.kind() == "call_expression" {
            call = Some(node);
        }
        brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
    });
    let call = call.expect("call expression");
    let mut budget = Budget {
        live: 0,
        peak: 0,
        limit: usize::MAX,
    };
    let fact = RUST_STRUCTURAL_SPEC
        .callee_provenance(call, source, &mut |_| Ok(()), Some(&mut budget))
        .expect("admitted provenance")
        .expect("Rust provenance");
    assert_eq!(fact.bounds, ["std::ops::Fn", "Send"]);
    let retained = vec_bytes::<String>(fact.bounds.capacity()).unwrap()
        + fact
            .bounds
            .iter()
            .map(|path| vec_bytes::<u8>(path.capacity()).unwrap())
            .sum::<usize>();
    assert_eq!(budget.live, retained);
    let peak = budget.peak;
    drop(fact);
    budget.release(retained);
    for limit in [0, peak - 1] {
        budget.limit = limit;
        assert!(matches!(
            RUST_STRUCTURAL_SPEC.callee_provenance(
                call,
                source,
                &mut |_| Ok(()),
                Some(&mut budget)
            ),
            Err(StructuralFactCollectorStop::Memory(_))
        ));
        assert_eq!(budget.live, 0);
    }
    assert!(matches!(
        RUST_STRUCTURAL_SPEC.callee_provenance(
            call,
            source,
            &mut |_| Err(StructuralFactCollectorStop::Cancelled),
            Some(&mut budget)
        ),
        Err(StructuralFactCollectorStop::Cancelled)
    ));
    assert_eq!(budget.live, 0);
    budget.limit = 0;
    assert!(matches!(
        RUST_STRUCTURAL_SPEC.call_site_context_limited_with_admission(tree.root_node(), source, usize::MAX, None, Some(&mut budget)),
        Err(brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Memory(_))
    ));
    let cancelled = brokk_bifrost_core::CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        RUST_STRUCTURAL_SPEC.call_site_context_limited_with_admission(tree.root_node(), source, usize::MAX, Some(&cancelled), Some(&mut budget)),
        Err(brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Cancelled)
    ));
    assert_eq!(budget.live, 0);
}

#[cfg(test)]
#[test]
fn canonical_context_reservation_releases_on_refusal() {
    use brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission;
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Budget {
        live: usize,
        peak: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit.saturating_sub(self.live) {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            self.peak = self.peak.max(self.live);
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let source = "fn f(v: i32) { match v { x | x => x.abs() } }";
    let tree = parse_rust_tree_for_test(source).expect("valid Rust syntax");
    let mut budget = Budget {
        live: 0,
        peak: 0,
        limit: usize::MAX,
    };
    let context = prepare_rust_call_site_context(tree.root_node(), source, None, Some(&mut budget))
        .expect("context fits");
    assert!(budget.live > 0);
    let peak = budget.peak;
    drop(context);
    budget.release(budget.live);
    budget.limit = peak - 1;
    assert!(matches!(
        prepare_rust_call_site_context(tree.root_node(), source, None, Some(&mut budget)),
        Err(crate::lexical_scope::RustPreparationStop::Memory(_))
    ));
    assert_eq!(budget.live, 0);
}

#[cfg(test)]
#[test]
fn literal_decoder_admits_and_releases_string_backing() {
    use brokk_bifrost_core::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Budget {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Budget {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit.saturating_sub(self.live) {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let source = r##"fn f() { let a = "a\n\u{123}z"; let b = r#"raw"#; }"##;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut literals = Vec::new();
    brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(tree.root_node(), true, |node| {
        if matches!(node.kind(), "string_literal" | "raw_string_literal") {
            literals.push(node);
        }
        brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
    });
    assert_eq!(literals.len(), 2);
    let mut budget = Budget { live: 0, limit: 0 };
    assert!(
        RUST_STRUCTURAL_SPEC
            .try_string_literal_value(literals[0], source, Some(&mut budget))
            .is_err()
    );
    assert_eq!(budget.live, 0);
    budget.limit = usize::MAX;
    for (literal, expected) in literals.into_iter().zip(["a\n\u{123}z", "raw"]) {
        let value = RUST_STRUCTURAL_SPEC
            .try_string_literal_value(literal, source, Some(&mut budget))
            .unwrap()
            .unwrap();
        assert_eq!(value, expected);
        let with_ranges =
            crate::cargo_routes::rust_static_string_literal_with_ranges(literal, source).unwrap();
        assert_eq!(with_ranges.value, expected);
        for (decoded, original) in with_ranges.ranges {
            assert_eq!(&value[decoded], &source[original]);
        }
        let bytes = vec_bytes::<u8>(value.capacity()).unwrap();
        assert_eq!(budget.live, bytes);
        drop(value);
        budget.release(bytes);
        assert_eq!(budget.live, 0);
    }
}

#[cfg(test)]
#[test]
fn embedded_forest_propagates_hook_memory_refusal() {
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxForest, EmbeddedSyntaxStop, EmbeddedSyntaxTree, StructuralSpec,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct RefusingSpec;
    impl StructuralSpec for RefusingSpec {
        fn language(&self) -> brokk_bifrost_core::analyzer::Language {
            brokk_bifrost_core::analyzer::Language::Rust
        }
        fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
            &[]
        }
        fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
            RUST_STRUCTURAL_SPEC.occurrence_role_support()
        }
        fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
            RUST_STRUCTURAL_SPEC.lexical_environment_support()
        }
        fn materialization_support(&self) -> &DeclarationMaterializationSupport {
            RUST_STRUCTURAL_SPEC.materialization_support()
        }
        fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
            RUST_STRUCTURAL_SPEC.reference_edge_support()
        }
        fn identity_route_support(&self) -> &IdentityRouteSupport {
            RUST_STRUCTURAL_SPEC.identity_route_support()
        }
        fn extract(&self, _node: Node<'_>, _kind: NormalizedKind, _sink: &mut RoleSink<'_>) {}
        fn embedded_syntax_kinds(&self) -> &'static [&'static str] {
            &["source_file"]
        }
        fn embedded_syntax(
            &self,
            _node: tree_sitter::Node<'_>,
            _source: &str,
            _admission: &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
        ) -> Result<Vec<EmbeddedSyntaxTree>, MemoryBudgetExceeded> {
            Err(MemoryBudgetExceeded {
                scope: MemoryBudgetScope::Request,
                attempted_bytes: 5,
                live_bytes: 3,
                capacity_bytes: 7,
            })
        }
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse("fn f() {}", None).unwrap();
    assert!(matches!(
        EmbeddedSyntaxForest::parse(&RefusingSpec, tree.root_node(), "fn f() {}", 100, None),
        Err(EmbeddedSyntaxStop::Memory(MemoryBudgetExceeded {
            attempted_bytes: 5,
            ..
        }))
    ));
}

#[cfg(test)]
#[test]
fn embedded_forest_records_wrapped_operand_bytes() {
    use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest;
    let source = "fn f() { vec![a, b]; }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let forest =
        EmbeddedSyntaxForest::parse(&RUST_STRUCTURAL_SPEC, tree.root_node(), source, 100, None)
            .unwrap();
    assert_eq!(forest.trees().len(), 2);
    for fragment in forest.trees() {
        assert_eq!(fragment.wrapped_bytes, "fn __bifrost_frag() { a }".len());
        assert_eq!(fragment.root().byte_range().len(), 1);
    }

    let source = "fn f() { println!(\"{value}\"); }";
    let tree = parser.parse(source, None).unwrap();
    let forest =
        EmbeddedSyntaxForest::parse(&RUST_STRUCTURAL_SPEC, tree.root_node(), source, 100, None)
            .unwrap();
    let capture = forest
        .trees()
        .iter()
        .find(|fragment| &source[fragment.root().byte_range()] == "value")
        .expect("format capture is present in the forest");
    assert_eq!(capture.wrapped_bytes, "fn __bifrost_frag() { value }".len());
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17822: dense macro fragment scratch must be admitted before native parsing"
)]
fn embedded_forest_dense_fragment_refuses_scratch_and_succeeds_with_capacity() {
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxAdmission, EmbeddedSyntaxForest, EmbeddedSyntaxStop, ForestAdmission,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Limit {
        live: usize,
        reject: Option<usize>,
        hit: bool,
    }
    impl EmbeddedSyntaxAdmission for Limit {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if self.reject == Some(bytes) {
                self.hit = true;
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.live,
                });
            }
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let operand = format!("{}x{}", "(".repeat(128), ")".repeat(128));
    let source = format!("fn f() {{ vec![{operand}]; }}");
    let tree = parse_rust_tree_for_test(&source).unwrap();
    let n = "fn __bifrost_frag() {  }".len() + operand.len();
    let mut limit = Limit {
        live: 0,
        reject: Some(crate::macro_matcher::rust_fragment_scratch_bytes(n)),
        hit: false,
    };
    assert!(matches!(
        EmbeddedSyntaxForest::parse_with_admission(
            &RUST_STRUCTURAL_SPEC,
            tree.root_node(),
            &source,
            5000,
            None,
            &mut limit
        ),
        Err(EmbeddedSyntaxStop::Memory(_))
    ));
    assert!(limit.hit);
    assert_eq!(limit.live, 0);
    limit.reject = None;
    {
        let mut frame = ForestAdmission::new(&mut limit);
        let forest = EmbeddedSyntaxForest::parse_with_admission(
            &RUST_STRUCTURAL_SPEC,
            tree.root_node(),
            &source,
            5000,
            None,
            &mut frame,
        )
        .unwrap();
        assert!(!forest.trees().is_empty());
        assert!(
            forest
                .trees()
                .iter()
                .any(|t| t.root().descendant_count() > 128)
        );
        drop(forest);
    }
    assert_eq!(limit.live, 0);
}

#[cfg(test)]
#[test]
fn embedded_forest_releases_admissions_on_refusal() {
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxAdmission, EmbeddedSyntaxForest, EmbeddedSyntaxStop,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Limit {
        live: usize,
        successes: usize,
        capacity: usize,
    }
    impl EmbeddedSyntaxAdmission for Limit {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.capacity - self.live {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.capacity,
                });
            }
            self.live += bytes;
            self.successes += usize::from(bytes != 0);
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let source = "fn f() { vec![a, b, c, d]; }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let mut limit = Limit {
        live: 0,
        successes: 0,
        capacity: 512,
    };
    assert!(matches!(
        EmbeddedSyntaxForest::parse_with_admission(
            &RUST_STRUCTURAL_SPEC,
            tree.root_node(),
            source,
            100,
            None,
            &mut limit
        ),
        Err(EmbeddedSyntaxStop::Memory(_))
    ));
    assert!(limit.successes > 0, "the refusal follows a live allocation");
    assert_eq!(limit.live, 0, "refusal releases every earlier admission");
    let cancellation = brokk_bifrost_core::CancellationToken::default();
    cancellation.cancel();
    assert!(matches!(
        EmbeddedSyntaxForest::parse_with_admission(
            &RUST_STRUCTURAL_SPEC,
            tree.root_node(),
            source,
            100,
            Some(&cancellation),
            &mut limit
        ),
        Err(EmbeddedSyntaxStop::Cancelled)
    ));
    assert_eq!(
        limit.live, 0,
        "cancellation releases the traversal admission"
    );
}

#[cfg(test)]
#[test]
fn embedded_forest_refuses_later_native_fragment_before_parse_and_unwinds() {
    use crate::macro_matcher::rust_fragment_retained_bytes;
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxAdmission, EmbeddedSyntaxForest, EmbeddedSyntaxStop,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Refuse {
        live: usize,
        first: usize,
        reject: usize,
        saw_first: bool,
    }
    impl EmbeddedSyntaxAdmission for Refuse {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes == self.reject {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.live,
                });
            }
            self.saw_first |= bytes == self.first;
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    for (source, first, rejected) in [
        ("fn f() { vec![a, bb]; }", "a", "bb"),
        ("fn f() { println!(\"{value}\"); }", "\"{value}\"", "value"),
    ] {
        let tree = parser.parse(source, None).unwrap();
        let bytes = |fragment: &str| {
            rust_fragment_retained_bytes("fn __bifrost_frag() {  }".len() + fragment.len())
        };
        let mut admission = Refuse {
            live: 0,
            first: bytes(first),
            reject: bytes(rejected),
            saw_first: false,
        };
        assert!(matches!(
            EmbeddedSyntaxForest::parse_with_admission(
                &RUST_STRUCTURAL_SPEC, tree.root_node(), source, 100, None, &mut admission
            ),
            Err(EmbeddedSyntaxStop::Memory(error)) if error.attempted_bytes == bytes(rejected)
        ));
        assert!(admission.saw_first, "the first fragment was admitted");
        assert_eq!(
            admission.live, 0,
            "refusal releases prior tree and buffer charges"
        );
    }
}

#[cfg(test)]
#[test]
fn embedded_forest_refuses_preliminary_list_parse_without_fallback() {
    use crate::macro_matcher::rust_fragment_retained_bytes;
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxAdmission, EmbeddedSyntaxForest, EmbeddedSyntaxStop,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct RefuseList {
        live: usize,
        reject: usize,
        attempts: usize,
    }
    impl EmbeddedSyntaxAdmission for RefuseList {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes == self.reject {
                self.attempts += 1;
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.live,
                });
            }
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    for (source, operand) in [
        ("fn f() { vec![a]; }", "a"),
        ("fn f() { info!(\"x\"); }", "\"x\""),
    ] {
        let tree = parser.parse(source, None).unwrap();
        let wrapped = format!("fn __bifrost_list() {{ let _ = [{operand}\n]; }}");
        let mut admission = RefuseList {
            live: 0,
            reject: rust_fragment_retained_bytes(wrapped.len()),
            attempts: 0,
        };
        assert!(matches!(
            EmbeddedSyntaxForest::parse_with_admission(
                &RUST_STRUCTURAL_SPEC,
                tree.root_node(),
                source,
                100,
                None,
                &mut admission
            ),
            Err(EmbeddedSyntaxStop::Memory(_))
        ));
        assert_eq!(
            admission.attempts, 1,
            "memory refusal must not fall back to another parse"
        );
        assert_eq!(admission.live, 0);
    }
}

#[cfg(test)]
#[test]
fn embedded_forest_refuses_format_parser_scratch_and_releases_prior_charges() {
    use crate::macro_matcher::rust_fragment_retained_bytes;
    use brokk_bifrost_core::analyzer::structural::spec::{
        EmbeddedSyntaxAdmission, EmbeddedSyntaxForest, EmbeddedSyntaxStop, forest_vec_bytes,
    };
    use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct RefuseFormat {
        live: usize,
        operand: usize,
        reject: usize,
        saw_operand: bool,
    }
    impl EmbeddedSyntaxAdmission for RefuseFormat {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if self.saw_operand && bytes == self.reject {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.live,
                });
            }
            self.saw_operand |= bytes == self.operand;
            self.live += bytes;
            Ok(())
        }
        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }
    let source = "fn f() { println!(\"alpha {value}\"); }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let mut admission = RefuseFormat {
        live: 0,
        operand: rust_fragment_retained_bytes("fn __bifrost_frag() { \"alpha {value}\" }".len()),
        reject: forest_vec_bytes::<char>("alpha {value}".chars().count()).unwrap(),
        saw_operand: false,
    };
    assert!(
        matches!(EmbeddedSyntaxForest::parse_with_admission(&RUST_STRUCTURAL_SPEC, tree.root_node(), source, 100, None, &mut admission), Err(EmbeddedSyntaxStop::Memory(error)) if error.attempted_bytes == admission.reject)
    );
    assert!(admission.saw_operand);
    assert_eq!(admission.live, 0);
}

use brokk_bifrost_core::analyzer::model::AmbientUseRole;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    CalleeSpineStep, attach_operator_role, attach_role_with_derived_name, attach_terminal_callee,
    field_name_in_parent, first_named_child, first_non_extra_named_child, is_field_of,
    nearest_ancestor, node_range, terminal_callee_leaf,
};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    linear_chain_tokens, qualified_path_chain_root, spelled_generic_arity,
};
use brokk_bifrost_core::analyzer::structural::callable::{
    CallKind, CallShapeCoverage, CallSiteContext, CallSiteFacts, CalleeProvenance,
    CalleeProvenanceFact, CalleeSupplier, CalleeTypeShape,
};
use brokk_bifrost_core::analyzer::structural::edges::{
    DEEP_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::facts::Span;
use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, NO_MATERIALIZATION_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    Namespace, OccurrenceRole, OccurrenceRoleSupport,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_REJECTIONS,
    HoistingClass, LexicalEnvironmentSupport, ScopeFormation, default_scope_formation,
};
use brokk_bifrost_core::analyzer::structural::result_use::{
    CallResultUse, CallResultUseIndex, CallResultUseOpenReason, CallResultUseSite,
    IntentionalDiscardKind,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    CuratedExportSurface, DEEP_IDENTITY_AXES, IdentityRouteSupport, RouteHopKind,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    KindRoleCapabilityTable, LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::{Language, Range};
use tree_sitter::Node;

use crate::declarations::rust_parameter_label_node;
use crate::syntax::{outer_attributes, unwrap_attributes};

/// The left-nested qualified-path chains of the Rust grammar, paired with the
/// field that names each link's own segment. A turbofish link
/// (`Vec::<u8>::new`) wraps its inner path in `generic_type`, which the chain
/// walk unwraps.
const RUST_PATH_CHAIN: &[(&str, Option<&str>)] = &[
    ("scoped_identifier", Some("name")),
    ("scoped_type_identifier", Some("name")),
];

const RUST_TASK_SPAWN_PATHS: &[&[&str]] = &[
    &["std", "thread", "spawn"],
    &["tokio", "spawn"],
    &["tokio", "task", "spawn_blocking"],
    &["rayon", "spawn"],
];

#[derive(Debug, Default)]
pub struct RustStructuralSpec;

pub static RUST_STRUCTURAL_SPEC: RustStructuralSpec = RustStructuralSpec;

fn rust_binding_needs_strict_selection(binder: Node<'_>) -> bool {
    let whole_arm = binder
        .parent()
        .is_some_and(|parent| parent.kind() == "match_pattern");
    let whole_let_condition = binder.parent().is_some_and(|parent| {
        parent.kind() == "let_condition"
            && parent
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.id() == binder.id())
    });
    let shorthand_field = binder.kind() == "shorthand_field_identifier"
        && binder
            .parent()
            .is_some_and(|parent| parent.kind() == "field_pattern");
    let mut ancestor = binder.parent();
    while let Some(parent) = ancestor {
        if parent.kind() == "let_declaration" && parent.child_by_field_name("alternative").is_some()
        {
            return true;
        }
        if matches!(parent.kind(), "or_pattern" | "reference_pattern") {
            return true;
        }
        if matches!(
            parent.kind(),
            "match_pattern" | "match_arm" | "let_condition"
        ) {
            return true;
        }
        if matches!(
            parent.kind(),
            "match_arm"
                | "let_declaration"
                | "let_condition"
                | "parameter"
                | "closure_parameters"
                | "for_expression"
        ) {
            break;
        }
        ancestor = parent.parent();
    }
    whole_arm || whole_let_condition || shorthand_field
}

fn rust_occurrence_needs_binding_verdict(node: Node<'_>, role: OccurrenceRole) -> bool {
    role == OccurrenceRole::Binder && rust_binding_needs_strict_selection(node)
}

/// Classify one exact Rust call expression without resolving its callee.  The
/// `drop` spelling is read only from the parser-selected function identifier;
/// no source-wide search is used.
pub fn rust_call_result_use(call: Node<'_>, source: &str) -> CallResultUseSite {
    let default = if call.kind() != "call_expression"
        || call.has_error()
        || has_recovery_ancestor(call)
    {
        CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
    } else if has_ancestor_of_kinds(call, &["closure_expression", "async_block", "gen_block"]) {
        CallResultUse::Open(CallResultUseOpenReason::DeferredContext)
    } else {
        let mut expression = call;
        loop {
            let Some(parent) = expression.parent() else {
                break CallResultUse::Open(CallResultUseOpenReason::UnclassifiedSyntax);
            };
            if parent.is_error() || parent.is_missing() {
                break CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax);
            }
            match parent.kind() {
                "parenthesized_expression"
                    if parent.named_child_count() == 1
                        && parent
                            .named_child(0)
                            .is_some_and(|child| child.id() == expression.id()) =>
                {
                    expression = parent;
                }
                "expression_statement"
                    if parent.named_child_count() == 1
                        && parent
                            .named_child(0)
                            .is_some_and(|child| child.id() == expression.id()) =>
                {
                    break CallResultUse::Discarded;
                }
                "let_declaration" if field_name_in_parent(parent, expression) == Some("value") => {
                    let pattern = parent
                        .child_by_field_name("pattern")
                        .expect("Rust let declarations have a pattern");
                    break if pattern.kind() == "_" {
                        CallResultUse::IntentionalDiscard(IntentionalDiscardKind::RustLetUnderscore)
                    } else {
                        CallResultUse::Consumed
                    };
                }
                "arguments" => {
                    let Some(outer_call) = parent.parent() else {
                        break CallResultUse::Consumed;
                    };
                    if outer_call.kind() == "call_expression"
                        && outer_call
                            .child_by_field_name("function")
                            .is_some_and(|function| {
                                function.kind() == "identifier"
                                    && function
                                        .utf8_text(source.as_bytes())
                                        .is_ok_and(|text| text == "drop")
                            })
                    {
                        break CallResultUse::IntentionalDiscard(IntentionalDiscardKind::RustDrop);
                    }
                    break CallResultUse::Consumed;
                }
                "closure_expression" | "async_block" | "gen_block" => {
                    break CallResultUse::Open(CallResultUseOpenReason::DeferredContext);
                }
                "macro_invocation" => {
                    break CallResultUse::Open(CallResultUseOpenReason::UnsupportedSyntax);
                }
                _ => break CallResultUse::Consumed,
            }
        }
    };
    CallResultUseSite::new(call.start_byte(), call.end_byte(), default)
}

/// One source-snapshot index of exact Rust call spans.
#[derive(Debug, Clone)]
pub struct RustCallResultUseIndex {
    inner: CallResultUseIndex,
}

impl RustCallResultUseIndex {
    pub fn new(root: Node<'_>, source: &str) -> Self {
        Self {
            inner: CallResultUseIndex::from_tree(root, |node| {
                (node.kind() == "call_expression").then(|| rust_call_result_use(node, source))
            }),
        }
    }

    pub fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<&CallResultUseSite, CallResultUseOpenReason> {
        self.inner.at_span(start_byte, end_byte)
    }

    pub fn sites(&self) -> &[CallResultUseSite] {
        self.inner.sites()
    }
}

fn macro_arguments(node: Node<'_>) -> Option<Node<'_>> {
    crate::declarations::rust_macro_invocation_arguments(node)
}

fn attach_macro_operand(sink: &mut RoleSink<'_>, invocation: Node<'_>, range: Span) {
    let target = invocation
        .descendant_for_byte_range(range.start_byte, range.end_byte)
        .expect("a macro operand lies inside its invocation");
    if target.byte_range() == (range.start_byte..range.end_byte) {
        sink.argument_maybe_named(target, None, false);
    } else {
        sink.argument_span(range);
    }
}

fn rust_modeled_sink_macro_layout(
    node: Node<'_>,
    source: &str,
) -> Option<crate::format_args::RustMacroRuntimeLayout> {
    let layout = crate::format_args::rust_macro_runtime_layout_for_path(
        node.child_by_field_name("macro")?,
        source,
    )?;
    // #10972: runtime arguments require non-std identity admission.
    (layout.owner != "log.__private_api").then_some(layout)
}

const RUST_KIND_ROLE_CAPABILITIES: KindRoleCapabilityTable = KindRoleCapabilityTable::new(&[
    (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Receiver, KindRoleSupport::Total),
    (NormalizedKind::Call, Role::Arg, KindRoleSupport::Total),
    (
        NormalizedKind::Call,
        Role::TypeArguments,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ConcurrentSpawn,
        Role::Callee,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ConcurrentSpawn,
        Role::Receiver,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ConcurrentSpawn,
        Role::Arg,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::ConcurrentSpawn,
        Role::TypeArguments,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Decorator, Role::Arg, KindRoleSupport::Total),
    (
        NormalizedKind::Decorator,
        Role::Kwarg,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Declaration,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Function,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Method,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Parameter,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Lambda,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Class,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Module,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Import,
        Role::Decorator,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Object,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::FieldAccess,
        Role::Field,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Left,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Right,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::Assignment,
        Role::Operator,
        KindRoleSupport::Total,
    ),
    (NormalizedKind::Import, Role::Module, KindRoleSupport::Total),
    (
        NormalizedKind::ForLoop,
        Role::Iterable,
        KindRoleSupport::Total,
    ),
    (
        NormalizedKind::CollectionLiteral,
        Role::Element,
        KindRoleSupport::EmittedWithoutCoverage,
    ),
]);

pub const RUST_KIND_TABLE: &[(&str, NormalizedKind)] = &[
    ("line_comment", NormalizedKind::Comment),
    ("block_comment", NormalizedKind::Comment),
    ("call_expression", NormalizedKind::Call),
    ("macro_invocation", NormalizedKind::Call),
    ("attribute", NormalizedKind::Decorator),
    ("field_declaration", NormalizedKind::Declaration),
    ("field_expression", NormalizedKind::FieldAccess),
    ("function_item", NormalizedKind::Function),
    ("function_signature_item", NormalizedKind::Function),
    ("parameter", NormalizedKind::Parameter),
    ("closure_expression", NormalizedKind::Lambda),
    ("async_block", NormalizedKind::Lambda),
    ("await_expression", NormalizedKind::Await),
    ("struct_item", NormalizedKind::Class),
    ("enum_item", NormalizedKind::Class),
    ("trait_item", NormalizedKind::Class),
    ("trait_alias", NormalizedKind::Class),
    // A `type` alias declares a type, so its fact is a type-namespace
    // declaration and its name inherits `Namespace::Type` through
    // `default_occurrence_namespace`. Recorded as a bare `Declaration`, the
    // alias name landed in the value namespace beside a same-named `const`
    // (#2911).
    ("type_item", NormalizedKind::Class),
    ("mod_item", NormalizedKind::Module),
    ("const_item", NormalizedKind::Assignment),
    ("static_item", NormalizedKind::Assignment),
    ("let_declaration", NormalizedKind::Assignment),
    ("assignment_expression", NormalizedKind::Assignment),
    ("compound_assignment_expr", NormalizedKind::Assignment),
    ("use_declaration", NormalizedKind::Import),
    ("identifier", NormalizedKind::Identifier),
    ("shorthand_field_identifier", NormalizedKind::Identifier),
    ("field_identifier", NormalizedKind::Identifier),
    ("scoped_identifier", NormalizedKind::Identifier),
    ("type_identifier", NormalizedKind::Identifier),
    ("char_literal", NormalizedKind::StringLiteral),
    ("string_literal", NormalizedKind::StringLiteral),
    ("raw_string_literal", NormalizedKind::StringLiteral),
    ("unary_expression", NormalizedKind::NumericLiteral),
    ("integer_literal", NormalizedKind::NumericLiteral),
    ("float_literal", NormalizedKind::NumericLiteral),
    ("negative_literal", NormalizedKind::NumericLiteral),
    ("boolean_literal", NormalizedKind::BooleanLiteral),
    ("return_expression", NormalizedKind::Return),
    ("if_expression", NormalizedKind::If),
    ("array_expression", NormalizedKind::CollectionLiteral),
    ("tuple_expression", NormalizedKind::CollectionLiteral),
    ("for_expression", NormalizedKind::ForLoop),
    ("while_expression", NormalizedKind::WhileLoop),
    ("loop_expression", NormalizedKind::Loop),
    // Every Rust scope-forming statement list is a `block`: function bodies,
    // loop and conditional bodies, and bare blocks in expression position.
    ("block", NormalizedKind::Block),
];

/// The last statement of a block. Comments are named extras in
/// tree-sitter-rust and a labeled block's `label` is a named child; neither is
/// a statement.
pub fn rust_block_last_statement(block: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = block.walk();
    block
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra() && child.kind() != "label")
        .last()
}

/// The expression a block evaluates to. A trailing `if`, `match`, `loop` or
/// block without `;` sits inside an `expression_statement`; the statement's
/// expression is the tail. A last statement ending in `;`, a `let` or an item
/// leaves the block without a tail value.
pub fn rust_block_tail_expression(block: Node<'_>) -> Option<Node<'_>> {
    let last = rust_block_last_statement(block)?;
    if last.kind() == "expression_statement" {
        let mut cursor = last.walk();
        if last.children(&mut cursor).any(|child| child.kind() == ";") {
            return None;
        }
        let mut cursor = last.walk();
        return last
            .named_children(&mut cursor)
            .find(|child| !child.is_extra());
    }
    let kind = last.kind();
    let declaration = kind.ends_with("_declaration")
        || kind.ends_with("_item")
        || matches!(kind, "macro_definition" | "empty_statement");
    (!declaration).then_some(last)
}

/// Remove transparent receiver parentheses without descending recursively.
pub fn rust_receiver_operand(node: Node<'_>) -> Node<'_> {
    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(node)
}

// Attribute wrappers carry syntax ownership but are not separate semantic
// values. Role targets must name the payload that becomes a structural fact.
fn attach_rust_role<'tree>(
    sink: &mut RoleSink<'_>,
    role: Role,
    target: Node<'tree>,
    name_of: impl FnOnce(Node<'tree>) -> Option<Node<'tree>>,
) {
    attach_role_with_derived_name(sink, role, unwrap_attributes(target), name_of);
}

fn rust_parenthesized_expression_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::single_named_child_matching(node, |child| {
        !child.is_extra()
    })
}

/// Grammar steps for the shared call-callee spine. A value expression has no step.
pub fn callee_spine_step(kind: &str) -> Option<CalleeSpineStep> {
    use CalleeSpineStep::{Field, Name, Operand};
    match kind {
        "identifier" | "field_identifier" | "type_identifier" => Some(Name),
        "field_expression" => Some(Field("field")),
        "scoped_identifier" | "scoped_type_identifier" => Some(Field("name")),
        "generic_function" => Some(Field("function")),
        "parenthesized_expression" => Some(Operand(rust_parenthesized_expression_child)),
        "expression_with_attribute" => Some(Operand(crate::syntax::attribute_payload)),
        _ => None,
    }
}

/// Collect every bound identifier introduced by a Rust `let` pattern in source
/// order, excluding wildcards, attributes, constructor/type paths, struct field
/// keys, and literals, and deduplicating names repeated across `or_pattern` arms.
fn add_rust_let_pattern_names(sink: &mut RoleSink<'_>, pattern: Node<'_>) {
    let source = sink.source();
    let mut seen_names = Vec::<&str>::new();
    let mut stack = vec![unwrap_attributes(pattern)];
    while let Some(current) = stack.pop() {
        let current = unwrap_attributes(current);
        match current.kind() {
            "identifier" | "shorthand_field_identifier" => {
                if let Ok(text) = current.utf8_text(source.as_bytes())
                    && !text.is_empty()
                    && text != "_"
                    && !seen_names.contains(&text)
                {
                    seen_names.push(text);
                    sink.add_name(current);
                }
            }
            "mut_pattern" | "ref_pattern" | "reference_pattern" | "captured_pattern"
            | "tuple_pattern" | "slice_pattern" | "or_pattern" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current
                    .named_children(&mut cursor)
                    .filter(|child| {
                        !matches!(
                            child.kind(),
                            "attribute_item"
                                | "inner_attribute_item"
                                | "mutable_specifier"
                                | "remaining_field_pattern"
                                | "_"
                        )
                    })
                    .collect();
                children.reverse();
                stack.extend(children);
            }
            "field_pattern" => {
                if let Some(subpattern) = current.child_by_field_name("pattern") {
                    stack.push(subpattern);
                } else if let Some(name) = current.child_by_field_name("name") {
                    stack.push(name);
                }
            }
            "struct_pattern" | "tuple_struct_pattern" => {
                let type_id = current.child_by_field_name("type").map(|ty| ty.id());
                let mut cursor = current.walk();
                let mut children: Vec<_> = current
                    .named_children(&mut cursor)
                    .filter(|child| {
                        Some(child.id()) != type_id
                            && !matches!(
                                child.kind(),
                                "attribute_item"
                                    | "inner_attribute_item"
                                    | "remaining_field_pattern"
                                    | "_"
                            )
                    })
                    .collect();
                children.reverse();
                stack.extend(children);
            }
            _ => {}
        }
    }
}

pub fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = unwrap_attributes(expression);
    loop {
        current = unwrap_attributes(current);
        match current.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "self" | "super" | "crate" => {
                return Some(current);
            }
            "scoped_identifier" | "scoped_type_identifier" | "struct_expression" => {
                current = current.child_by_field_name("name")?
            }
            "generic_type" => current = current.child_by_field_name("type")?,
            "generic_function" => current = current.child_by_field_name("function")?,
            "field_expression" => current = current.child_by_field_name("field")?,
            "call_expression" => current = current.child_by_field_name("function")?,
            "mut_pattern" | "ref_pattern" => current = first_non_extra_named_child(current)?,
            "parenthesized_expression" => current = first_non_extra_named_child(current)?,
            _ => return None,
        }
    }
}

fn attach_scoped_receiver(sink: &mut RoleSink<'_>, function: Node<'_>) {
    if function.kind() != "scoped_identifier" {
        return;
    }
    if let Some(path) = function.child_by_field_name("path") {
        attach_rust_role(sink, Role::Receiver, path, expression_name_node);
    }
}

/// Publish the written generic arguments attached to a call's callee path.
/// Rust uses `generic_function` for `make::<T>()` and `generic_type` for the
/// turbofish in a scoped path such as `Wrapper::<T>::new()`. The path fields
/// are followed iteratively so nested qualified names do not require a
/// source-text parser or recursive Rust calls.
fn attach_call_type_arguments(sink: &mut RoleSink<'_>, function: Node<'_>) {
    let mut pending = vec![function];
    let mut groups = Vec::new();
    while let Some(node) = pending.pop() {
        match node.kind() {
            "generic_function" | "generic_type" => {
                if let Some(arguments) = node.child_by_field_name("type_arguments") {
                    groups.push(arguments);
                }
                let field = if node.kind() == "generic_function" {
                    "function"
                } else {
                    "type"
                };
                if let Some(inner) = node.child_by_field_name(field) {
                    pending.push(inner);
                }
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(path) = node.child_by_field_name("path") {
                    pending.push(path);
                }
            }
            "bracketed_type" => {
                if let Some(inner) = first_non_extra_named_child(node) {
                    pending.push(inner);
                }
            }
            "qualified_type" => {
                if let Some(inner) = node.child_by_field_name("type") {
                    pending.push(inner);
                }
                if let Some(alias) = node.child_by_field_name("alias") {
                    pending.push(alias);
                }
            }
            _ => {}
        }
    }
    groups.sort_by_key(|node| node.start_byte());
    for arguments in groups {
        for index in 0..arguments.named_child_count() {
            if !sink.should_continue() {
                return;
            }
            let Some(argument) = arguments
                .named_child(index)
                .filter(|child| !child.is_extra())
            else {
                continue;
            };
            let argument = unwrap_attributes(argument);
            sink.role_maybe_named(
                Role::TypeArguments,
                argument,
                expression_name_node(argument),
            );
        }
    }
}

pub fn call_function_target(mut function: Node<'_>) -> Node<'_> {
    while function.kind() == "generic_function" {
        let Some(inner) = function.child_by_field_name("function") else {
            break;
        };
        function = inner;
    }
    function
}

/// Return the receiver and named member when a Rust call uses method syntax.
/// Generic call wrappers are transparent, but parentheses are not: `(value.field)()`
/// calls a computed field value rather than spelling a method call.
pub fn rust_method_call_parts(function: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let function = call_function_target(function);
    if function.kind() != "field_expression" {
        return None;
    }
    let member = function.child_by_field_name("field")?;
    (member.kind() == "field_identifier")
        .then(|| function.child_by_field_name("value"))
        .flatten()
        .map(|receiver| (receiver, member))
}

/// Whether a named syntax node is not an extra such as a comment.
pub fn rust_non_extra_node(node: &Node<'_>) -> bool {
    !node.is_extra()
}

/// Whether a reference expression spells a raw address rather than a borrow.
pub fn rust_reference_is_raw(node: Node<'_>) -> bool {
    (0..node.child_count())
        .any(|index| node.child(index).is_some_and(|child| child.kind() == "raw"))
}

/// The written call arguments, excluding extras such as comments. Attributes
/// can remove an argument, so their presence leaves the arity unknown.
pub fn rust_call_arguments(arguments: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut cursor = arguments.walk();
    let mut actuals = arguments.named_children(&mut cursor).collect::<Vec<_>>();
    if actuals
        .iter()
        .any(|argument| crate::syntax::outer_attributes(*argument).next().is_some())
    {
        None
    } else {
        actuals.retain(rust_non_extra_node);
        Some(actuals)
    }
}

fn is_numeric_literal_node(node: Node<'_>) -> bool {
    matches!(node.kind(), "integer_literal" | "float_literal")
}

fn is_negative_numeric_unary(node: Node<'_>) -> bool {
    node.kind() == "unary_expression"
        && node
            .children(&mut node.walk())
            .find(|child| !child.is_extra())
            .is_some_and(|operator| operator.kind() == "-")
        && first_non_extra_named_child(node).is_some_and(is_numeric_literal_node)
}

fn is_inside_negative_numeric_wrapper(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    parent.kind() == "negative_literal" || is_negative_numeric_unary(parent)
}

fn is_qualified_task_spawn(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    let function = call_function_target(function);
    if !matches!(
        function.kind(),
        "scoped_identifier" | "scoped_type_identifier"
    ) {
        return false;
    }
    let segments = if crate::graph_support::rust_path_is_leading_absolute(function) {
        let Some(segments) = crate::graph_support::rust_path_segments(function) else {
            return false;
        };
        segments
    } else {
        linear_chain_tokens(
            function,
            RUST_PATH_CHAIN,
            &["generic_type", "generic_function"],
        )
    };
    RUST_TASK_SPAWN_PATHS.iter().any(|expected| {
        segments.len() == expected.len()
            && segments
                .iter()
                .zip(expected.iter())
                .all(|(segment, expected)| {
                    segment
                        .utf8_text(source.as_bytes())
                        .is_ok_and(|actual| actual == *expected)
                })
    })
}

fn attach_use_module(sink: &mut RoleSink<'_>, node: Node<'_>) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "identifier" | "scoped_identifier" | "self" | "super" | "crate" => {
                attach_rust_role(sink, Role::Module, node, expression_name_node);
            }
            "use_as_clause" => {
                if let Some(alias) = node.child_by_field_name("alias") {
                    attach_rust_role(sink, Role::Module, alias, expression_name_node);
                } else if let Some(first) = first_named_child(node) {
                    pending.push(first);
                }
            }
            "scoped_use_list" => {
                if let Some(list) = node.child_by_field_name("list") {
                    pending.push(list);
                }
            }
            _ => {
                // Reverse the push order to preserve the recursive walk's output.
                brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                    node,
                    &mut pending,
                );
            }
        }
    }
}

fn function_item_is_method(node: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        match parent.kind() {
            "impl_item" | "trait_item" => return true,
            "function_item" => return false,
            _ => current = parent.parent(),
        }
    }
    false
}

fn is_inside_derive_attribute(node: Node<'_>, source: &str) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        match parent.kind() {
            "token_tree" => current = parent.parent(),
            "attribute" => {
                return first_named_child(parent).is_some_and(|name| {
                    name.kind() == "identifier" && name.utf8_text(source.as_bytes()) == Ok("derive")
                });
            }
            _ => return false,
        }
    }
    false
}

/// Attach `decorators` edges for the outer attributes written above `item`.
///
/// Tree-sitter-rust 0.24 stores an item's outer attributes in a grammar-owned
/// `attributes` group. Inner `#![...]` attributes remain separate nodes that
/// configure the enclosing module rather than the item.
fn attach_outer_attribute_decorators(sink: &mut RoleSink<'_>, item: Node<'_>) {
    for attribute_item in outer_attributes(item) {
        if let Some(attribute) = first_non_extra_named_child(attribute_item) {
            attach_rust_role(
                sink,
                Role::Decorator,
                attribute,
                first_non_extra_named_child,
            );
        }
    }
}

fn attach_inner_attribute_decorators(sink: &mut RoleSink<'_>, container: Node<'_>) {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if child.kind() != "inner_attribute_item" {
            continue;
        }
        if let Some(attribute) = first_non_extra_named_child(child) {
            attach_rust_role(
                sink,
                Role::Decorator,
                attribute,
                first_non_extra_named_child,
            );
        }
    }
}

/// An outer attribute is source preserving only when every effective meta
/// item selected by its parsed `cfg_attr` tree has a known inert path.
fn rust_attribute_preserves_body(
    attribute: Node<'_>,
    source: &str,
    context: Option<&CallSiteContext>,
) -> bool {
    let Some(item) = attribute.parent() else {
        return false;
    };
    if item.kind() != "attribute_item" {
        return false;
    }
    let owner_scope = item
        .parent()
        .and_then(|attributes| attributes.parent())
        .and_then(|owner| owner.parent());
    crate::resolution::rust_effective_attributes(std::iter::once(item), source).is_some_and(
        |attributes| {
            !attributes.is_empty()
                && attributes.into_iter().all(|attribute| {
                    if attribute.path.len() != 1 {
                        return false;
                    }
                    let name = crate::declarations::rust_node_text(attribute.path[0], source);
                    if name == "test" {
                        let unshadowed = owner_scope.is_some_and(|scope| {
                            if let Some(context) = context {
                                // Canonical preparation folds the complete ancestor
                                // proof once. Replaying the chain here would make
                                // deeply nested test owners quadratic again.
                                context.test_attribute_scope_unshadowed(scope.id())
                            } else {
                                crate::lexical_scope::rust_test_attribute_unshadowed_bounded(
                                    scope,
                                    source,
                                    &mut |_| Ok::<(), std::convert::Infallible>(()),
                                )
                                .expect("uncapped test-attribute proof")
                            }
                        });
                        if !unshadowed {
                            return false;
                        }
                    }
                    matches!(
                        name,
                        "test"
                            | "cfg"
                            | "allow"
                            | "warn"
                            | "deny"
                            | "forbid"
                            | "expect"
                            | "inline"
                            | "cold"
                            | "must_use"
                            | "doc"
                            | "deprecated"
                            | "track_caller"
                            | "derive"
                            | "automatically_derived"
                            | "non_exhaustive"
                            | "repr"
                    )
                })
        },
    )
}

fn attach_attribute_arguments(sink: &mut RoleSink<'_>, arguments: Node<'_>) {
    fn emit(sink: &mut RoleSink<'_>, segment: &[Node<'_>]) {
        let Some(first) = segment.first().copied() else {
            return;
        };
        let last = *segment.last().unwrap();
        let span = Span {
            start_byte: first.start_byte(),
            end_byte: last.end_byte(),
        };
        if segment.len() == 1 && first.kind() == "identifier" {
            sink.argument_maybe_named(first, Some(first), false);
        } else if segment.len() >= 3 && first.kind() == "identifier" && segment[1].kind() == "=" {
            if segment.len() == 3
                && matches!(
                    segment[2].kind(),
                    "string_literal"
                        | "char_literal"
                        | "integer_literal"
                        | "float_literal"
                        | "boolean_literal"
                )
            {
                sink.kwarg(first, segment[2]);
            } else {
                sink.kwarg_value_span(
                    first,
                    Span {
                        start_byte: segment[2].start_byte(),
                        end_byte: last.end_byte(),
                    },
                );
            }
        } else {
            sink.argument_span(span);
        }
    }
    let mut segment = Vec::new();
    for index in 1..arguments.child_count().saturating_sub(1) {
        if !sink.should_continue() {
            break;
        }
        let child = arguments.child(index).unwrap();
        if child.is_extra() {
            continue;
        }
        if child.kind() == "," {
            emit(sink, &segment);
            segment.clear();
        } else {
            segment.push(child);
        }
    }
    emit(sink, &segment);
}

fn derive_path_module(node: Node<'_>) -> Option<Node<'_>> {
    let separator = node.prev_sibling()?;
    (separator.kind() == "::")
        .then(|| separator.prev_named_sibling())
        .flatten()
        .filter(|module| module.kind() == "identifier")
}

static RUST_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
    .supported(OccurrenceRole::DeclarationName)
    .supported(OccurrenceRole::Binder)
    .supported(OccurrenceRole::LabelOrKey)
    .supported(OccurrenceRole::TypeOperand)
    .supported(OccurrenceRole::PathSegment)
    .supported(OccurrenceRole::ImportAlias)
    .supported(OccurrenceRole::ImportTarget)
    .supported(OccurrenceRole::ReceiverPosition)
    .supported(OccurrenceRole::MemberPosition)
    .supported(OccurrenceRole::PatternPosition)
    .supported(OccurrenceRole::ValueReference)
    .supported(OccurrenceRole::CalleePosition);

const RUST_DECLARATION_HEADS: &[&str] = &[
    "function_item",
    "function_signature_item",
    "struct_item",
    "enum_item",
    "union_item",
    "trait_item",
    "trait_alias",
    "type_item",
    "const_item",
    "static_item",
    "mod_item",
    "macro_definition",
    "decl_macro",
    "field_declaration",
    "enum_variant",
    "associated_type",
    "extern_crate_declaration",
    "type_parameter",
    "const_parameter",
];

/// Whether this node sits inside a `use` tree, which is what separates an
/// import target from an ordinary path reference spelled the same way.
fn rust_is_in_use_tree(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "use_declaration" => return true,
            "scoped_identifier" | "scoped_use_list" | "use_list" | "use_as_clause"
            | "use_wildcard" => current = parent,
            _ => return false,
        }
    }
    false
}

/// Classify one Rust identifier token by its AST position.
///
/// Raw identifiers need no special handling here: `r#type` lexes as a single
/// `identifier` token, so `let r#type = ...` reaches the same binder arm as any
/// other let pattern. Stripping the `r#` prefix is a spelling concern, not a
/// role concern.
// Grammar-only pattern roles, shared by direct extraction and the linear
// canonical context walk (whose cursor already supplies the parent field).
fn rust_pattern_occurrence_role(
    parent_kind: &str,
    field: Option<&str>,
    direct: bool,
    shorthand: bool,
) -> Option<OccurrenceRole> {
    Some(match parent_kind {
        "parameter" | "let_declaration" | "let_condition" | "for_expression"
            if field == Some("pattern") && direct =>
        {
            OccurrenceRole::Binder
        }
        // A scoped path in pattern position (`E::Variant`, `Local::A`,
        // `std::cmp::Ordering::Less`) is a value path. Only a pattern that is
        // the identifier itself can bind; the terminal segment of a path can
        // never introduce a binding (#16682).
        "parameter" | "let_declaration" | "let_condition" | "for_expression"
            if field == Some("pattern") =>
        {
            OccurrenceRole::PatternPosition
        }
        "closure_parameters" | "ref_pattern" | "reference_pattern" | "mut_pattern"
        | "or_pattern" | "tuple_pattern" | "slice_pattern" | "captured_pattern" => {
            if direct {
                OccurrenceRole::Binder
            } else {
                OccurrenceRole::PatternPosition
            }
        }
        "match_pattern" if field == Some("condition") => OccurrenceRole::ValueReference,
        "match_pattern" if direct => OccurrenceRole::Binder,
        "match_pattern" => OccurrenceRole::PatternPosition,
        "field_pattern" if field == Some("pattern") && direct => OccurrenceRole::Binder,
        "field_pattern" if field == Some("pattern") => OccurrenceRole::PatternPosition,
        "field_pattern" if shorthand => OccurrenceRole::Binder,
        "field_pattern" if field == Some("name") => OccurrenceRole::MemberPosition,
        "tuple_struct_pattern" => match field {
            Some("type") => OccurrenceRole::PatternPosition,
            _ if !direct => OccurrenceRole::PatternPosition,
            _ => OccurrenceRole::Binder,
        },
        "struct_pattern" if field == Some("type") => OccurrenceRole::PatternPosition,
        _ => return None,
    })
}

pub(crate) fn rust_occurrence_role(node: Node<'_>) -> Option<OccurrenceRole> {
    if !matches!(
        node.kind(),
        "identifier" | "field_identifier" | "type_identifier" | "shorthand_field_identifier"
    ) {
        return None;
    }

    let mut anchor = node;
    let mut parent = anchor.parent()?;
    // Lifetimes and loop labels have their own Rust namespaces. They are
    // neither value nor type references in the source occurrence inventory.
    if parent.kind() == "lifetime" {
        return None;
    }
    while matches!(
        parent.kind(),
        "scoped_identifier" | "scoped_type_identifier"
    ) {
        if !is_field_of(parent, anchor, "name") {
            return Some(OccurrenceRole::PathSegment);
        }
        anchor = parent;
        parent = anchor.parent()?;
    }

    // Only the terminal path identifier is a callee. Qualifiers retain their
    // existing role and namespace. This includes local closure/function-pointer
    // callees without declaration resolution, and excludes generic arguments.
    let mut callee = anchor;
    while let Some(parent) = callee.parent() {
        match parent.kind() {
            "generic_function" if is_field_of(parent, callee, "function") => callee = parent,
            "parenthesized_expression" => callee = parent,
            "call_expression" if is_field_of(parent, callee, "function") => {
                return Some(OccurrenceRole::CalleePosition);
            }
            _ => break,
        }
    }

    let field = field_name_in_parent(parent, anchor);
    let parent_kind = parent.kind();
    // Function-type parameter patterns label signature slots; they do not
    // introduce executable bindings or refer to declarations. Keep this
    // limited to the label selected by the shared parameter helper so type
    // operands in the parameter and return types retain their normal roles.
    // The parameter's own list must be the function type's `parameters`
    // field: a real function nested in a const expression inside the type
    // (`fn([u8; { const fn n(x: usize) -> usize { x } n(1) }])`) keeps its
    // binder.
    if parent_kind == "parameter"
        && rust_parameter_label_node(parent).is_some_and(|label| label.id() == node.id())
        && parent.parent().is_some_and(|list| {
            list.parent().is_some_and(|owner| {
                owner.kind() == "function_type"
                    && owner
                        .child_by_field_name("parameters")
                        .is_some_and(|parameters| parameters.id() == list.id())
            })
        })
    {
        return None;
    }
    if let Some(role) = rust_pattern_occurrence_role(
        parent_kind,
        field,
        anchor.id() == node.id(),
        node.kind() == "shorthand_field_identifier",
    ) {
        return Some(role);
    }
    let role = match parent_kind {
        "use_as_clause" if field == Some("alias") => OccurrenceRole::ImportAlias,
        "scoped_use_list" if field == Some("path") => OccurrenceRole::PathSegment,
        _ if rust_is_in_use_tree(anchor) => OccurrenceRole::ImportTarget,
        _ if field == Some("name") && RUST_DECLARATION_HEADS.contains(&parent_kind) => {
            OccurrenceRole::DeclarationName
        }

        "field_expression" => match field {
            Some("field") => OccurrenceRole::MemberPosition,
            Some("value") => OccurrenceRole::ReceiverPosition,
            _ => OccurrenceRole::ValueReference,
        },
        "field_initializer" if field == Some("field") => OccurrenceRole::MemberPosition,
        _ if node.kind() == "type_identifier" => OccurrenceRole::TypeOperand,
        _ if node.kind() == "field_identifier" => OccurrenceRole::MemberPosition,
        _ => OccurrenceRole::ValueReference,
    };
    Some(role)
}

/// The binding one Rust binder token introduces, and the interval it is in
/// effect over.
///
/// This generalizes the intervals `analyzer::rust::lexical_scope` already
/// computes for its private shadowing queries: a `let` is in effect from the
/// end of its declaration to the end of its block, so re-binding the same name
/// is two bindings with adjacent intervals; a `match` arm's pattern is in
/// effect over that arm only; a `for` pattern over the loop body; and
/// parameters over their whole callable.
fn rust_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    let form = nearest_ancestor(binder, |kind| {
        matches!(
            kind,
            "let_declaration"
                | "let_condition"
                | "for_expression"
                | "match_arm"
                | "parameter"
                | "closure_parameters"
                | "self_parameter"
        )
    })?;
    match form.kind() {
        "parameter"
            if form.parent().is_some_and(|parameters| {
                parameters.kind() == "parameters"
                    && parameters
                        .parent()
                        .is_some_and(|owner| owner.kind() == "function_signature_item")
            }) =>
        {
            None
        }
        "parameter" | "closure_parameters" | "self_parameter" => Some(BindingActivation {
            kind: BindingKind::Parameter,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        "for_expression" => {
            let body = form.child_by_field_name("body")?;
            Some(BindingActivation {
                kind: BindingKind::LoopVariable,
                hoisting: HoistingClass::DeclaredHead,
                activation: node_range(body),
            })
        }
        "match_arm" => Some(BindingActivation {
            kind: BindingKind::PatternBinder,
            hoisting: HoistingClass::DeclaredHead,
            activation: node_range(form),
        }),
        "let_condition" => {
            // A let-chain binder is visible in later `&&` conditions as well
            // as the body, but never in its own initializer or the else arm.
            let owner = nearest_ancestor(form, |kind| {
                matches!(kind, "if_expression" | "while_expression")
            })?;
            let body = match owner.kind() {
                "if_expression" => owner.child_by_field_name("consequence"),
                "while_expression" => owner.child_by_field_name("body"),
                _ => None,
            }?;
            Some(BindingActivation {
                kind: BindingKind::PatternBinder,
                hoisting: HoistingClass::DeclaredHead,
                activation: Range {
                    start_byte: form.end_byte(),
                    end_byte: body.end_byte(),
                    start_line: form.end_position().row + 1,
                    end_line: body.end_position().row + 1,
                },
            })
        }
        _ => Some(BindingActivation {
            kind: BindingKind::Local,
            hoisting: HoistingClass::SourceOrder,
            activation: Range {
                start_byte: form.end_byte(),
                end_byte: scope.end_byte,
                start_line: form.end_position().row + 1,
                end_line: scope.end_line,
            },
        }),
    }
}

/// Per-file structural hooks borrowing the caller's sole lexical projection.
pub struct RustStructuralFileHooks<'scope, 'tree> {
    pub scope: &'scope crate::lexical_scope::RustPlainScope<'tree>,
}

impl<'tree> brokk_bifrost_core::analyzer::structural::spec::StructuralFileHooks<'tree>
    for RustStructuralFileHooks<'_, 'tree>
{
    fn callee_provenance(
        &self,
        node: Node<'tree>,
        source: &str,
        charge: &mut dyn FnMut(
            usize,
        ) -> Result<
            (),
            brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
        >,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<
        Option<CalleeProvenanceFact>,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        rust_callee_provenance_with(
            node,
            source,
            charge,
            &mut |site, charge| self.scope.local_binding_at(site, charge),
            admission,
            brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Memory,
        )
        .map(Some)
    }
}

// Provenance depends only on this blob's syntax, unlike dispatch or models.
// Keep it on the persisted structural node array alongside other call facts:
// every call-shape read already loads that node, avoiding another join or a
// query-time reparse. STRUCTURAL_FACTS_VERSION invalidates old array layouts.
#[cfg(test)]
fn rust_callee_provenance<E>(
    call: Node<'_>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<CalleeProvenanceFact, E> {
    rust_callee_provenance_with(
        call,
        source,
        charge,
        &mut |site, charge| {
            crate::lexical_scope::rust_value_binding_at_bounded(site, source, charge)
        },
        None,
        |_| unreachable!("unbounded callee admission"),
    )
}

struct RustCalleeMemory<'a, E> {
    frame: Option<brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame<'a>>,
    error: fn(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded) -> E,
}

impl<E> RustCalleeMemory<'_, E> {
    fn push<T>(&mut self, values: &mut Vec<T>, value: T) -> Result<(), E> {
        if let Some(frame) = &mut self.frame {
            brokk_bifrost_core::analyzer::structural::admission::try_push(values, value, frame)
                .map_err(self.error)
        } else {
            values.push(value);
            Ok(())
        }
    }

    fn reserve_string(&mut self, bytes: usize) -> Result<(), E> {
        if let Some(frame) = &mut self.frame {
            brokk_bifrost_core::analyzer::structural::admission::reserve_array::<u8>(bytes, frame)
                .map_err(self.error)?;
        }
        Ok(())
    }

    fn finish(self, fact: &CalleeProvenanceFact) -> Result<(), E> {
        if let Some(frame) = self.frame {
            use brokk_bifrost_core::analyzer::structural::admission::vec_bytes;
            let mut retained = vec_bytes::<String>(fact.bounds.capacity()).map_err(self.error)?;
            for path in &fact.bounds {
                retained = retained
                    .checked_add(vec_bytes::<u8>(path.capacity()).map_err(self.error)?)
                    .expect("admitted callee bounds fit");
            }
            frame.transfer(retained);
        }
        Ok(())
    }
}

fn rust_callee_provenance_with<'tree, E>(
    call: Node<'tree>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    lookup: &mut impl FnMut(
        Node<'tree>,
        &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E>,
    admission: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
    error: fn(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded) -> E,
) -> Result<CalleeProvenanceFact, E> {
    let mut memory = RustCalleeMemory {
        frame: admission
            .map(brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new),
        error,
    };
    let fact = rust_callee_provenance_in(call, source, charge, lookup, &mut memory)?;
    memory.finish(&fact)?;
    Ok(fact)
}

fn rust_callee_provenance_in<'tree, E>(
    call: Node<'tree>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    lookup: &mut impl FnMut(
        Node<'tree>,
        &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E>,
    memory: &mut RustCalleeMemory<'_, E>,
) -> Result<CalleeProvenanceFact, E> {
    let Some(function) = call.child_by_field_name("function") else {
        return Ok(rust_unknown_callee_provenance());
    };
    let method_receiver = rust_method_call_parts(function);
    let mut callee = rust_callee_value(
        method_receiver.map_or(function, |(receiver, _)| receiver),
        charge,
    )?;
    // A local alias (`let f = init;`) carries the provenance of the binding
    // its initializer selects. Each hop resolves the initializer at its own
    // position, so shadowing on either side keeps the nearest binding, and
    // `let f = f;` reads the binding before it.
    let mut aliases: Vec<(Node<'_>, Node<'_>)> = Vec::new();
    let binding = loop {
        charge(1)?;
        if matches!(callee.kind(), "scoped_identifier" | "generic_function")
            || (callee.kind() == "field_expression" && method_receiver.is_some())
        {
            break None;
        }
        // A callable stored in a field needs value-flow provenance. In a method
        // call the receiver was selected above, so nominal receivers still carry
        // their own parameter type evidence.
        if !matches!(callee.kind(), "identifier" | "self") {
            return Ok(rust_unknown_callee_provenance());
        }
        let Some(binding) = lookup(callee, charge)? else {
            break None;
        };
        if let Some((alias, _)) = aliases.last() {
            // A binding is visible only after its own initializer, so every
            // hop moves to an earlier binding and the chain terminates.
            debug_assert!(binding.start_byte() < alias.start_byte());
        }
        if binding.kind() == "let_declaration"
            && binding
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "identifier")
            && let Some(value) = binding.child_by_field_name("value")
            && value.kind() != "closure_expression"
        {
            memory.push(&mut aliases, (binding, callee))?;
            callee = rust_callee_value(value, charge)?;
            continue;
        }
        break Some(binding);
    };
    let fact = rust_binding_callee_provenance(callee, binding, source, charge, memory)?;
    if fact.provenance == CalleeProvenance::Unknown || aliases.is_empty() {
        return Ok(fact);
    }
    // A write to an alias or to its source can replace the value between the
    // initializer and the call, including from a later loop iteration.
    if let Some(binding) = binding {
        memory.push(&mut aliases, (binding, callee))?;
    }
    for (binding, occurrence) in aliases {
        if rust_binding_may_be_written_with(binding, occurrence, source, charge, lookup)? {
            return Ok(rust_unknown_callee_provenance());
        }
    }
    Ok(fact)
}

fn rust_unknown_callee_provenance() -> CalleeProvenanceFact {
    CalleeProvenanceFact {
        provenance: CalleeProvenance::Unknown,
        supplier: None,
        shape: CalleeTypeShape::Unknown,
        bounds: Vec::new(),
    }
}

/// The value a callee or alias initializer reads, through parentheses,
/// borrows and dereferences.
fn rust_callee_value<'tree, E>(
    mut value: Node<'tree>,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<Node<'tree>, E> {
    loop {
        charge(1)?;
        let inner = match value.kind() {
            "parenthesized_expression" => value.named_child(0),
            "reference_expression" => value.child_by_field_name("value"),
            "unary_expression"
                if value
                    .child(0)
                    .is_some_and(|operator| operator.kind() == "*") =>
            {
                value.named_child(0)
            }
            _ => None,
        };
        let Some(inner) = inner else {
            return Ok(value);
        };
        value = inner;
    }
}

/// Whether any use of a value binding may replace the value it holds.
/// `occurrence` is a use that selected the binding and supplies its spelling.
///
/// Rust writes an initialized binding only when it is declared `mut`, so an
/// immutable binding needs no scan. A use of a mutable one in its scope is
/// a write when it may assign, mutably borrow or autoref it, and the scan
/// re-resolves each such use so a shadowing binding's writes do not count.
pub fn rust_binding_may_be_written<'tree, E>(
    binding: Node<'tree>,
    occurrence: Node<'tree>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<bool, E> {
    rust_binding_may_be_written_with(binding, occurrence, source, charge, &mut |site, charge| {
        crate::lexical_scope::rust_value_binding_at_bounded(site, source, charge)
    })
}

fn rust_binding_may_be_written_with<'tree, E>(
    binding: Node<'tree>,
    occurrence: Node<'tree>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    lookup: &mut impl FnMut(
        Node<'tree>,
        &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E>,
) -> Result<bool, E> {
    let mut mutable = match binding.kind() {
        // `&mut self` borrows mutably; only `mut self` is a mutable binding.
        "self_parameter" => binding
            .child(0)
            .is_some_and(|first| first.kind() == "mutable_specifier"),
        "mut_pattern" => true,
        _ => {
            let mut cursor = binding.walk();
            binding
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "mut_pattern")
                || binding
                    .named_children(&mut cursor)
                    .any(|child| child.kind() == "mutable_specifier")
        }
    };
    if !mutable && let Some(pattern) = binding.child_by_field_name("pattern") {
        mutable = rust_pattern_contains_bounded(pattern, charge, |node| {
            matches!(node.kind(), "mut_pattern" | "mutable_specifier")
        })?;
    }
    if !mutable {
        return Ok(false);
    }
    let (root, after_binding) = if binding.kind() == "let_declaration" {
        // A let is in effect from its end to the end of its block.
        (
            crate::syntax::parent_outside_attributes(binding)
                .expect("a let declaration has an enclosing block"),
            Some(binding.end_byte()),
        )
    } else if let Some(body) = nearest_ancestor(binding, |kind| {
        matches!(
            kind,
            "function_item" | "function_signature_item" | "closure_expression"
        )
    })
    .and_then(|callable| callable.child_by_field_name("body"))
    {
        (body, None)
    } else {
        return Ok(false);
    };
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_tree_preorder};
    let name = crate::declarations::rust_node_text(occurrence, source);
    let mut written = false;
    try_walk_tree_preorder(root, true, |node| {
        if node == root && after_binding.is_some() {
            return Ok(WalkControl::Continue);
        }
        if !node.is_named() || after_binding.is_some_and(|start| node.start_byte() < start) {
            return Ok(WalkControl::SkipChildren);
        }
        charge(1)?;
        let named_use = match node.kind() {
            "self" => true,
            "identifier" => matches!(
                rust_occurrence_role(node),
                Some(OccurrenceRole::ValueReference | OccurrenceRole::ReceiverPosition)
            ),
            _ => false,
        };
        if named_use
            && crate::declarations::rust_node_text(node, source) == name
            && rust_occurrence_may_write(node, charge)?
        {
            match lookup(node, charge)? {
                Some(selected) if selected.id() != binding.id() => {}
                _ => {
                    written = true;
                    return Ok(WalkControl::Break);
                }
            }
        }
        Ok(WalkControl::Continue)
    })?;
    Ok(written)
}

/// Whether a value use may write the binding it names: an assignment target,
/// including a destructuring one, a `&mut` borrow or `ref mut` pattern
/// scrutinee of a place it roots, a method receiver (autoref can borrow
/// mutably), or a macro input, which can expand to any of these.
fn rust_occurrence_may_write<E>(
    occurrence: Node<'_>,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<bool, E> {
    let mut node = occurrence;
    // Composite expressions are transparent only to an assignment target;
    // anywhere else they hold a moved or copied value, not the place.
    let mut place = true;
    while let Some(parent) = node.parent() {
        charge(1)?;
        match parent.kind() {
            "token_tree" => return Ok(true),
            "assignment_expression" | "compound_assignment_expr" => {
                return Ok(is_field_of(parent, node, "left"));
            }
            "reference_expression" => {
                let mut cursor = parent.walk();
                return Ok(place
                    && parent
                        .named_children(&mut cursor)
                        .any(|child| child.kind() == "mutable_specifier"));
            }
            "let_declaration" | "let_condition" if place && is_field_of(parent, node, "value") => {
                return match parent.child_by_field_name("pattern") {
                    Some(pattern) => rust_pattern_borrows_mutably(pattern, charge),
                    None => Ok(false),
                };
            }
            "match_expression" if place && is_field_of(parent, node, "value") => {
                let Some(arms) = parent.child_by_field_name("body") else {
                    return Ok(false);
                };
                let mut cursor = arms.walk();
                for arm in arms.named_children(&mut cursor) {
                    if let Some(pattern) = arm.child_by_field_name("pattern")
                        && rust_pattern_borrows_mutably(pattern, charge)?
                    {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            "field_expression" if place && is_field_of(parent, node, "value") => {
                // A method call, with or without a turbofish.
                let call = nearest_ancestor(parent, |kind| kind != "generic_function");
                if call.is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call
                            .child_by_field_name("function")
                            .is_some_and(|function| call_function_target(function) == parent)
                }) {
                    return Ok(true);
                }
            }
            "index_expression" if place && parent.named_child(0) == Some(node) => {}
            "unary_expression"
                if place
                    && parent
                        .child(0)
                        .is_some_and(|operator| operator.kind() == "*") => {}
            "parenthesized_expression" => {}
            "call_expression" if is_field_of(parent, node, "arguments") => place = false,
            "tuple_expression"
            | "array_expression"
            | "arguments"
            | "field_initializer"
            | "shorthand_field_initializer"
            | "field_initializer_list"
            | "struct_expression" => place = false,
            _ => return Ok(false),
        }
        node = parent;
    }
    Ok(false)
}

/// Whether a pattern binds part of its scrutinee by `ref mut`.
fn rust_pattern_borrows_mutably<E>(
    pattern: Node<'_>,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<bool, E> {
    rust_pattern_contains_bounded(pattern, charge, |node| {
        node.kind() == "ref_pattern"
            && node
                .named_child(0)
                .is_some_and(|inner| inner.kind() == "mut_pattern")
    })
}

/// Scan named pattern nodes in preorder without a heap stack.
fn rust_pattern_contains_bounded<E>(
    pattern: Node<'_>,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    mut predicate: impl FnMut(Node<'_>) -> bool,
) -> Result<bool, E> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_tree_preorder};
    let mut found = false;
    try_walk_tree_preorder(pattern, true, |node| {
        if node != pattern && !node.is_named() {
            return Ok(WalkControl::SkipChildren);
        }
        charge(1)?;
        if predicate(node) {
            found = true;
            Ok(WalkControl::Break)
        } else {
            Ok(WalkControl::Continue)
        }
    })?;
    Ok(found)
}

/// Classify the value binding `callee` selected; `None` is a named item.
fn rust_binding_callee_provenance<E>(
    callee: Node<'_>,
    binding: Option<Node<'_>>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    memory: &mut RustCalleeMemory<'_, E>,
) -> Result<CalleeProvenanceFact, E> {
    let mut fact = rust_unknown_callee_provenance();
    let Some(binding) = binding else {
        fact.provenance = CalleeProvenance::Declared;
        return Ok(fact);
    };
    if binding.kind() == "let_declaration" {
        if binding
            .child_by_field_name("value")
            .is_some_and(|value| value.kind() == "closure_expression")
        {
            fact.provenance = CalleeProvenance::LocalClosure;
        }
        return Ok(fact);
    }
    let mut ancestor = binding.parent();
    let mut parameters = None;
    let mut callable = None;
    while let Some(node) = ancestor {
        charge(1)?;
        if matches!(node.kind(), "parameters" | "closure_parameters") {
            parameters = Some(node);
        }
        if matches!(node.kind(), "function_item" | "closure_expression") {
            callable = Some(node);
            break;
        }
        ancestor = node.parent();
    }
    let Some(parameters) = parameters else {
        return Ok(fact);
    };
    let Some(callable) = callable else {
        return Ok(fact);
    };
    let is_closure = callable.kind() == "closure_expression";
    let mut ordinal = 0;
    for index in 0..parameters.named_child_count() {
        charge(1)?;
        let parameter =
            unwrap_attributes(parameters.named_child(index).expect("indexed parameter"));
        if matches!(
            parameter.kind(),
            "line_comment" | "block_comment" | "attribute_item"
        ) {
            continue;
        }
        if parameter.id() == binding.id() {
            break;
        }
        if parameter.kind() != "self_parameter" {
            ordinal += 1;
        }
    }
    let supplier = if binding.kind() == "self_parameter" || callee.kind() == "self" {
        CalleeSupplier::Receiver
    } else if is_closure {
        CalleeSupplier::ClosureParameter(ordinal)
    } else {
        CalleeSupplier::Parameter(ordinal)
    };
    if binding.kind() == "self_parameter" {
        let mut owner = callable.parent();
        while let Some(node) = owner {
            charge(1)?;
            match node.kind() {
                "trait_item" => {
                    fact.provenance = CalleeProvenance::CallerSupplied;
                    fact.supplier = Some(supplier);
                    break;
                }
                "impl_item" | "source_file" => break,
                _ => owner = node.parent(),
            }
        }
        return Ok(fact);
    }
    let Some(mut ty) = binding.child_by_field_name("type") else {
        if is_closure {
            fact.provenance = CalleeProvenance::CallerSupplied;
            fact.supplier = Some(supplier);
        }
        return Ok(fact);
    };
    while ty.kind() == "reference_type" {
        charge(1)?;
        let Some(inner) = ty.child_by_field_name("type") else {
            return Ok(fact);
        };
        ty = inner;
    }
    fact.shape = match ty.kind() {
        "dynamic_type" => CalleeTypeShape::DynTrait,
        "abstract_type" => CalleeTypeShape::ImplTrait,
        "function_type" => CalleeTypeShape::FnPointer,
        _ => CalleeTypeShape::Nominal,
    };
    if matches!(ty.kind(), "dynamic_type" | "abstract_type") {
        if let Some(bounds) = ty.child_by_field_name("trait") {
            rust_callee_bound_paths(bounds, source, charge, memory, &mut fact.bounds)?;
        }
    } else if ty.kind() == "type_identifier" {
        let type_name = crate::declarations::rust_node_text(ty, source);
        let mut generic = false;
        if let Some(formals) = callable.child_by_field_name("type_parameters") {
            let mut cursor = formals.walk();
            for parameter in formals.named_children(&mut cursor) {
                charge(1)?;
                if parameter.kind() == "type_parameter"
                    && parameter.child_by_field_name("name").is_some_and(|name| {
                        crate::declarations::rust_node_text(name, source) == type_name
                    })
                {
                    generic = true;
                    if let Some(bounds) = parameter.child_by_field_name("bounds") {
                        rust_callee_bound_paths(bounds, source, charge, memory, &mut fact.bounds)?;
                    }
                }
            }
        }
        if generic {
            let mut cursor = callable.walk();
            for clause in callable.named_children(&mut cursor) {
                charge(1)?;
                if clause.kind() != "where_clause" {
                    continue;
                }
                let mut cursor = clause.walk();
                for predicate in clause.named_children(&mut cursor) {
                    charge(1)?;
                    if predicate.child_by_field_name("left").is_some_and(|left| {
                        left.kind() == "type_identifier"
                            && crate::declarations::rust_node_text(left, source) == type_name
                    }) && let Some(bounds) = predicate.child_by_field_name("bounds")
                    {
                        rust_callee_bound_paths(bounds, source, charge, memory, &mut fact.bounds)?;
                    }
                }
            }
            if !fact.bounds.is_empty() {
                fact.shape = if fact.bounds.iter().any(|path| {
                    // Paths are already selected and assembled from AST nodes;
                    // matching their value is not parsing source syntax.
                    matches!(path.as_str(), "Fn" | "FnMut" | "FnOnce")
                        || ["::Fn", "::FnMut", "::FnOnce"]
                            .iter()
                            .any(|suffix| path.ends_with(suffix))
                }) {
                    CalleeTypeShape::FnBoundGeneric
                } else {
                    CalleeTypeShape::TraitBoundGeneric
                };
            }
        }
    }
    if is_closure
        || !matches!(
            fact.shape,
            CalleeTypeShape::Nominal | CalleeTypeShape::Unknown
        )
    {
        fact.provenance = CalleeProvenance::CallerSupplied;
        fact.supplier = Some(supplier);
    } else {
        fact.provenance = CalleeProvenance::Declared;
    }
    Ok(fact)
}

/// Inline and where-clause bounds on one structurally selected type. Callers
/// select the lexical binder first; matching identifier values here does not
/// infer a binding from spelling.
pub fn rust_declared_type_bounds<'tree>(
    owner: Node<'tree>,
    ty: Node<'tree>,
    source: &str,
) -> Vec<Node<'tree>> {
    let path = |node: Node<'tree>| {
        // The native parameter rows select bare names. For a projection,
        // compare plain path structure only; generic projections need their
        // substitutions and must not inherit a differently applied bound.
        let mut qualifier = node;
        loop {
            if qualifier.kind() == "generic_type" {
                return None;
            }
            let Some(parent_path) = qualifier.child_by_field_name("path") else {
                break;
            };
            qualifier = parent_path;
        }
        crate::graph_support::rust_path_segments(node).map(|nodes| {
            nodes
                .into_iter()
                .map(|part| {
                    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                        crate::declarations::rust_node_text(part, source),
                    )
                })
                .collect::<Vec<_>>()
        })
    };
    let expected = path(ty);
    let same = |node: Node<'tree>| {
        node.kind() == ty.kind()
            && crate::graph_support::rust_path_is_leading_absolute(node)
                == crate::graph_support::rust_path_is_leading_absolute(ty)
            && expected
                .as_ref()
                .is_some_and(|expected| path(node).as_ref() == Some(expected))
    };
    let mut result = Vec::new();
    if let Some(parameters) = owner.child_by_field_name("type_parameters") {
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            if parameter.child_by_field_name("name").is_some_and(same)
                && let Some(bounds) = parameter.child_by_field_name("bounds")
            {
                result.push(bounds);
            }
        }
    }
    let mut cursor = owner.walk();
    for clause in owner.named_children(&mut cursor) {
        if clause.kind() != "where_clause" {
            continue;
        }
        let mut cursor = clause.walk();
        for predicate in clause.named_children(&mut cursor) {
            if predicate.child_by_field_name("left").is_some_and(same)
                && let Some(bounds) = predicate.child_by_field_name("bounds")
            {
                result.push(bounds);
            }
        }
    }
    result
}

fn rust_callee_bound_paths<E>(
    bounds: Node<'_>,
    source: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
    memory: &mut RustCalleeMemory<'_, E>,
    result: &mut Vec<String>,
) -> Result<(), E> {
    use brokk_bifrost_core::analyzer::tree_walk::{
        WalkControl, try_walk_named_children_preorder_control,
    };
    try_walk_named_children_preorder_control(bounds, |node| {
        if node != bounds
            && node.parent().is_some_and(|parent| {
                parent.kind() == "function_type"
                    && parent.child_by_field_name("trait") != Some(node)
            })
        {
            return Ok(WalkControl::SkipChildren);
        }
        charge(1)?;
        match node.kind() {
            "function_type" => Ok(WalkControl::Continue),
            "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                let mut count = 0usize;
                let mut bytes = 0usize;
                let found =
                    crate::declarations::visit_rust_nominal_type_path(node, source, &mut |part| {
                        bytes += part.len() + usize::from(count != 0) * 2;
                        count += 1;
                        Ok::<_, E>(())
                    })?;
                if found {
                    charge(count)?;
                    memory.reserve_string(bytes)?;
                    let mut path = String::with_capacity(bytes);
                    crate::declarations::visit_rust_nominal_type_path(node, source, &mut |part| {
                        if !path.is_empty() {
                            path.push_str("::");
                        }
                        path.push_str(part);
                        Ok::<_, E>(())
                    })?;
                    memory.push(result, path)?;
                }
                Ok(WalkControl::SkipChildren)
            }
            "trait_bounds"
            | "bounded_type"
            | "higher_ranked_trait_bound"
            | "removed_trait_bound" => {
                for _ in 0..node.named_child_count() {
                    charge(1)?;
                }
                Ok(WalkControl::Continue)
            }
            _ => Ok(WalkControl::SkipChildren),
        }
    })?;
    Ok(())
}

// The canonical builder has no query-work stop in its return type. In
// particular, cancellation cannot be mistaken for a semantic Open verdict.
fn prepare_rust_call_site_context(
    root: Node<'_>,
    source: &str,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
    admission: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
) -> Result<CallSiteContext, crate::lexical_scope::RustPreparationStop> {
    use crate::lexical_scope::{RustCanonicalPatternIndex, RustPatternName, RustPreparationWork};
    use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
    use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
    let mut frame = admission.map(AdmissionFrame::new);
    let mut work = RustPreparationWork::new(
        cancellation,
        frame.as_mut().map(|frame| frame as &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission),
    );
    let index = RustCanonicalPatternIndex::prepare(root, source, &mut work)?;
    let mut verdicts = brokk_bifrost_core::hash::HashMap::default();
    let mut primary_method_calls = brokk_bifrost_core::hash::HashSet::default();
    let mut stack = Vec::new();
    work.push(&mut stack, (root, false, false))?;
    while let Some((node, inherited_strict, binder)) = stack.pop() {
        work.charge(1)?;
        if node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .and_then(rust_method_call_parts)
                .is_some()
            && !node.has_error()
            && !node.is_missing()
        {
            work.insert_set(&mut primary_method_calls, node.id())?;
        }
        let shorthand = node.kind() == "shorthand_field_identifier";
        if binder && (inherited_strict || shorthand) {
            let verdict = match index.classify(node) {
                RustPatternName::Binding => BindingCandidateVerdict::Binding,
                RustPatternName::ValueItem => BindingCandidateVerdict::ValueItem,
                RustPatternName::Unknown => BindingCandidateVerdict::Open,
            };
            work.insert(&mut verdicts, node.id(), verdict)?;
        }
        // This is the same boundary rule as rust_binding_needs_strict_selection,
        // folded once per ancestor rather than walked anew by each binder.
        let child_strict = match node.kind() {
            "let_declaration" => node.child_by_field_name("alternative").is_some(),
            "or_pattern" | "reference_pattern" | "match_pattern" | "match_arm"
            | "let_condition" => true,
            "parameter" | "closure_parameters" | "for_expression" => false,
            _ => inherited_strict,
        };
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                work.charge(1)?;
                let child = cursor.node();
                if child.is_named() {
                    let binder = matches!(
                        child.kind(),
                        "identifier"
                            | "field_identifier"
                            | "type_identifier"
                            | "shorthand_field_identifier"
                    ) && rust_pattern_occurrence_role(
                        node.kind(),
                        cursor.field_name(),
                        true,
                        child.kind() == "shorthand_field_identifier",
                    ) == Some(OccurrenceRole::Binder);
                    work.push(&mut stack, (child, child_strict, binder))?;
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
    work.charge(0)?;
    if let Some(frame) = frame {
        use brokk_bifrost_core::allocation_size::hash_table_heap_bytes;
        let retained = hash_table_heap_bytes(
            verdicts.capacity(),
            std::mem::size_of::<(usize, BindingCandidateVerdict)>(),
        ) + hash_table_heap_bytes(
            primary_method_calls.capacity(),
            std::mem::size_of::<usize>(),
        ) + hash_table_heap_bytes(
            index.test_scopes.capacity(),
            std::mem::size_of::<(usize, bool)>(),
        );
        frame.transfer(retained);
    }
    Ok(CallSiteContext::with_binding_candidate_verdicts(verdicts)
        .with_test_attribute_scopes(index.test_scopes)
        .with_primary_method_calls(primary_method_calls))
}

impl StructuralSpec for RustStructuralSpec {
    fn scope_formation(&self, kind: NormalizedKind) -> ScopeFormation {
        if kind == NormalizedKind::Module {
            ScopeFormation::BindingScope
        } else {
            default_scope_formation(kind)
        }
    }

    fn scope_formation_needs_syntax(&self, kind: NormalizedKind) -> bool {
        kind == NormalizedKind::Module
    }

    fn scope_node_opens_scope(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        kind != NormalizedKind::Module || node.child_by_field_name("body").is_some()
    }

    fn scope_stops_binding_lookup(
        &self,
        kind: NormalizedKind,
        _namespace: Option<Namespace>,
    ) -> bool {
        kind == NormalizedKind::Module
    }
    fn boolean_literal_is_reserved(&self) -> bool {
        true
    }

    fn null_literal_is_reserved(&self) -> bool {
        true
    }

    fn loop_child_frequency(&self, loop_node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{OncePerEntry, PerIteration, Unknown};
        let is_field = |field| loop_node.child_by_field_name(field) == Some(child);
        match loop_node.kind() {
            "for_expression" if is_field("value") => OncePerEntry,
            "for_expression" if is_field("pattern") || is_field("body") => PerIteration,
            "while_expression" if is_field("condition") || is_field("body") => PerIteration,
            "loop_expression" if is_field("body") => PerIteration,
            _ => Unknown,
        }
    }

    fn call_site_context(&self, root: Node<'_>, source: &str) -> CallSiteContext {
        prepare_rust_call_site_context(root, source, None, None)
            .expect("canonical Rust preparation without cancellation")
    }

    fn call_site_context_limited(
        &self,
        root: Node<'_>,
        source: &str,
        _max_work_items: usize,
        cancellation: Option<&brokk_bifrost_core::CancellationToken>,
    ) -> Result<
        CallSiteContext,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        // The surrounding query collector owns its allowance. Rust syntax
        // preparation is complete and can stop only for cancellation.
        prepare_rust_call_site_context(root, source, cancellation, None)
            .map_err(|stop| match stop {
                crate::lexical_scope::RustPreparationStop::Cancelled => brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Cancelled,
                crate::lexical_scope::RustPreparationStop::Memory(error) => brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Memory(error),
            })
    }

    fn call_site_context_limited_with_admission(
        &self,
        root: Node<'_>,
        source: &str,
        _max_work_items: usize,
        cancellation: Option<&brokk_bifrost_core::CancellationToken>,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<
        CallSiteContext,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        prepare_rust_call_site_context(root, source, cancellation, admission).map_err(|stop| match stop {
            crate::lexical_scope::RustPreparationStop::Cancelled => brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Cancelled,
            crate::lexical_scope::RustPreparationStop::Memory(error) => brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Memory(error),
        })
    }

    fn supports_unsafe_context(&self) -> bool {
        true
    }

    fn unsafe_context_value(
        &self,
        node: Node<'_>,
        charge: &mut dyn FnMut(
            usize,
        ) -> Result<
            (),
            brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
        >,
    ) -> Result<
        Option<bool>,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        crate::ownership::rust_node_is_in_unsafe_context_bounded(node, charge).map(Some)
    }

    fn callee_provenance(
        &self,
        node: Node<'_>,
        source: &str,
        charge: &mut dyn FnMut(
            usize,
        ) -> Result<
            (),
            brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
        >,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<
        Option<CalleeProvenanceFact>,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        rust_callee_provenance_with(
            node,
            source,
            charge,
            &mut |site, charge| {
                crate::lexical_scope::rust_value_binding_at_bounded(site, source, charge)
            },
            admission,
            brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop::Memory,
        )
        .map(Some)
    }

    fn embedded_syntax_kinds(&self) -> &'static [&'static str] {
        &["token_tree"]
    }
    fn embedded_syntax(
        &self,
        node: Node<'_>,
        source: &str,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    ) -> Result<
        Vec<brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        if node.kind() != "token_tree" {
            return Ok(Vec::new());
        }
        let Some(invocation) = node
            .parent()
            .filter(|parent| parent.kind() == "macro_invocation")
        else {
            return Ok(Vec::new());
        };
        let Some(operands) =
            crate::macro_matcher::parse_macro_operands_for_forest(invocation, source, admission)?
        else {
            return Ok(Vec::new());
        };
        let operand_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
            crate::macro_matcher::ParsedMacroOperand,
        >(operands.capacity())?;
        let path = invocation
            .child_by_field_name("macro")
            .expect("parsed invocation has a path");
        let path_capacity = path
            .descendant_count()
            .checked_mul(4)
            .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?;
        let path_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
            Node<'_>,
        >(path_capacity)?;
        let argument_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
            crate::format_args::RustFormatMacroArgument,
        >(operands.len())?;
        admission.reserve(argument_bytes)?;
        let mut possible_name_bytes = 0usize;
        for operand in &operands {
            let node = operand.node();
            if node.kind() == "assignment_expression"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "identifier"
                && node.child_by_field_name("right").is_some()
            {
                let bytes = brokk_bifrost_core::allocation_size::conservative_heap_bytes(
                    left.end_byte() - left.start_byte(),
                );
                possible_name_bytes = possible_name_bytes
                    .checked_add(bytes)
                    .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?;
                admission.reserve(bytes)?;
            }
        }
        admission.reserve(path_bytes)?;
        let arguments =
            crate::format_args::macro_arguments_from_operands(invocation, source, &operands);
        admission.release(path_bytes);
        assert_eq!(
            arguments.capacity(),
            operands.len(),
            "argument collection uses its exact iterator length"
        );
        let actual_name_bytes = arguments
            .iter()
            .filter_map(|argument| argument.name.as_ref())
            .map(|name| brokk_bifrost_core::allocation_size::conservative_heap_bytes(name.len()))
            .try_fold(0usize, usize::checked_add)
            .ok_or_else(crate::macro_matcher::fragment_allocation_overflow)?;
        assert!(actual_name_bytes <= possible_name_bytes);
        admission.release(possible_name_bytes - actual_name_bytes);
        assert_eq!(
            operands.len(),
            arguments.len(),
            "each operand has one argument"
        );
        let mut named = Vec::new();
        for argument in &arguments {
            if let Some(name) = argument.name.as_deref() {
                brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
                    &mut named, 1, admission,
                )?;
                named.push(name);
            }
        }
        admission.reserve(path_bytes)?;
        let format_index =
            crate::format_args::rust_macro_format_operand(invocation, source, &arguments);
        admission.release(path_bytes);
        let mut captures = match format_index.and_then(|index| operands.get(index)) {
            Some(operand) => crate::format_args::rust_format_capture_trees(
                operand.node(),
                source,
                &named,
                admission,
            )?,
            None => Vec::new(),
        };
        let named_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<&str>(
            named.capacity(),
        )?;
        drop(named);
        admission.release(named_bytes);
        let capture_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
            brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree,
        >(captures.capacity())?;
        let mut trees = Vec::new();
        brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
            &mut trees,
            operands.len(),
            admission,
        )?;
        for (operand, argument) in operands.into_iter().zip(arguments) {
            trees.push(
                brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxTree {
                    anchor: node.id(),
                    range: argument.value_range,
                    wrapped_bytes: crate::macro_matcher::wrapped_fragment_len(
                        operand.binding.fragment,
                        operand.binding.end_byte - operand.binding.start_byte,
                    ),
                    tree: operand.tree,
                },
            );
        }
        admission.release(operand_bytes);
        admission.release(argument_bytes);
        admission.release(actual_name_bytes);
        brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
            &mut trees,
            captures.len(),
            admission,
        )?;
        trees.append(&mut captures);
        drop(captures);
        admission.release(capture_bytes);
        Ok(trees)
    }

    fn language(&self) -> Language {
        Language::Rust
    }

    fn generator_construct(
        &self,
        node: Node<'_>,
        _kind: NormalizedKind,
        source: &str,
    ) -> Option<&'static str> {
        if node.kind() == "macro_invocation" {
            return Some("rust_macro_invocation");
        }
        if node.kind() == "attribute" {
            return Some(if rust_attribute_preserves_body(node, source, None) {
                "rust_body_preserving_attribute"
            } else {
                "rust_opaque_attribute"
            });
        }
        None
    }

    fn generator_construct_with_context(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        source: &str,
        context: &CallSiteContext,
    ) -> Option<&'static str> {
        if node.kind() == "attribute" {
            return Some(
                if rust_attribute_preserves_body(node, source, Some(context)) {
                    "rust_body_preserving_attribute"
                } else {
                    "rust_opaque_attribute"
                },
            );
        }
        self.generator_construct(node, kind, source)
    }

    fn supports_boolean_literal_value(&self) -> bool {
        true
    }

    fn supports_async_callable_value(&self) -> bool {
        true
    }

    fn supports_string_literal_value(&self) -> bool {
        true
    }

    fn string_literal_value_may_be_absent(&self, node: Node<'_>, source: &str) -> bool {
        match node.kind() {
            // The released Rust grammar represents cooked byte and C strings
            // (`b"..."`, `c"..."`) with the ordinary string-literal node and
            // raw byte and C strings (`br"..."`, `cr"..."`) with the raw-string
            // node. Their prefix is a value classification after the grammar
            // has selected the literal node; none of them has a decoded UTF-8
            // string value. Only an unprefixed spelling is a `str`.
            "string_literal" => {
                let Some(spelling) = source.get(node.start_byte()..node.end_byte()) else {
                    return false;
                };
                !spelling.starts_with('"')
                    || node.has_error()
                    || crate::cargo_routes::rust_cooked_string_literal_has_invalid_escape(
                        node, source,
                    )
            }
            "raw_string_literal" => {
                let Some(spelling) = source.get(node.start_byte()..node.end_byte()) else {
                    return false;
                };
                !spelling.starts_with('r') || node.has_error()
            }
            _ => false,
        }
    }

    fn string_literal_has_no_str_value(&self, spelling: &str) -> bool {
        // Recognize only spellings known to have no `str` value. Unknown or
        // malformed spellings remain incomplete.
        spelling.starts_with('\'')
            || ["b'", "b\"", "br\"", "br#", "c\"", "cr\"", "cr#"]
                .iter()
                .any(|prefix| spelling.starts_with(prefix))
    }

    fn string_literal_value(&self, node: Node<'_>, source: &str) -> Option<String> {
        match node.kind() {
            "string_literal" | "raw_string_literal" => {
                crate::cargo_routes::rust_static_string_literal(node, source)
            }
            // Rust normalizes character literals under the existing
            // string_literal kind for cross-language query compatibility, but
            // their token has no child structure from which this string-value
            // axis can be established. They remain selectable by kind/text.
            "char_literal" => None,
            _ => None,
        }
    }
    fn try_string_literal_value(
        &self,
        node: Node<'_>,
        source: &str,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<Option<String>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        if !matches!(node.kind(), "string_literal" | "raw_string_literal") || node.has_error() {
            return Ok(None);
        }
        brokk_bifrost_core::analyzer::structural::admission::try_bounded_string(
            node.end_byte() - node.start_byte(),
            admission,
            || self.string_literal_value(node, source),
        )
    }

    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        // Refinement and embedded-leaf outputs beyond the grammar kind table.
        &[NormalizedKind::ConcurrentSpawn, NormalizedKind::Method]
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        RUST_KIND_TABLE
    }

    fn call_site_facts(
        &self,
        node: Node<'_>,
        source: &str,
        context: &CallSiteContext,
    ) -> Option<CallSiteFacts> {
        if node.kind() == "call_expression" {
            if context.is_primary_method_call(node.id()) {
                let mut facts = CallSiteFacts::unrefined();
                facts.callee_name_fixed_by_method_syntax = true;
                return Some(facts);
            }
            let function = node.child_by_field_name("function")?;
            return matches!(
                call_function_target(function).kind(),
                "scoped_identifier" | "scoped_type_identifier"
            )
            .then(|| CallSiteFacts::of_kind(CallKind::Function));
        }
        if node.kind() != "macro_invocation" {
            return None;
        }
        let coverage = if rust_modeled_sink_macro_layout(node, source).is_some()
            && if rust_modeled_sink_macro_layout(node, source)
                .is_some_and(|layout| layout.owner == "alloc")
            {
                crate::format_args::rust_vec_macro_arguments(node, source).is_ok()
            } else {
                crate::format_args::rust_format_macro_arguments(node, source).is_ok()
            } {
            CallShapeCoverage::ExactMacroDerived
        } else if node
            .child_by_field_name("macro")
            .and_then(|path| crate::format_args::rust_macro_runtime_layout_for_path(path, source))
            .is_some_and(|layout| layout.owner == "log.__private_api")
            && crate::format_args::rust_format_macro_arguments(node, source).is_ok_and(
                |arguments| {
                    crate::format_args::rust_logging_format_operand(node, source, &arguments)
                        .is_some()
                },
            )
        {
            CallShapeCoverage::CandidateMacroDerived
        } else if crate::macro_matcher::invocation_names_matches(node, source)
            && crate::macro_matcher::parse_macro_operands(node, source).is_some()
        {
            // #11251: a matches! with native operands is a candidate for the
            // intrinsic alternate; its identity is proved at query time.
            CallShapeCoverage::CandidateMacroDerived
        } else {
            CallShapeCoverage::UnknownMacroDerived
        };
        Some(CallSiteFacts::of_coverage(coverage))
    }

    fn refine_kind(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        source: &str,
        _context: &CallSiteContext,
    ) -> NormalizedKind {
        if kind == NormalizedKind::Call && is_qualified_task_spawn(node, source) {
            NormalizedKind::ConcurrentSpawn
        } else if kind == NormalizedKind::Identifier
            && node.kind() == "identifier"
            && is_inside_derive_attribute(node, source)
        {
            NormalizedKind::Decorator
        } else if kind == NormalizedKind::Function && function_item_is_method(node) {
            NormalizedKind::Method
        } else if kind == NormalizedKind::Assignment
            && matches!(node.kind(), "const_item" | "static_item")
            && node.child_by_field_name("value").is_none()
        {
            NormalizedKind::Declaration
        } else {
            kind
        }
    }

    fn kind_role_capabilities(&self) -> Option<&'static KindRoleCapabilityTable> {
        Some(&RUST_KIND_ROLE_CAPABILITIES)
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        &[(NormalizedKind::Assignment, Role::Operator)]
    }

    fn should_extract(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        if kind == NormalizedKind::NumericLiteral {
            if node.kind() == "unary_expression" {
                return is_negative_numeric_unary(node);
            }
            if is_numeric_literal_node(node) && is_inside_negative_numeric_wrapper(node) {
                return false;
            }
        }

        kind != NormalizedKind::Assignment
            || node.kind() != "let_declaration"
            || node.child_by_field_name("value").is_some()
    }

    fn secondary_kind(
        &self,
        node: Node<'_>,
        primary_kind: NormalizedKind,
    ) -> Option<NormalizedKind> {
        // An initialized Rust `const` or `static` item keeps primary kind
        // `Assignment` for `:left`/`:right` queries and also satisfies
        // `Declaration` (#15153). Items without a value refine to `Declaration`
        // alone.
        (primary_kind == NormalizedKind::Assignment
            && matches!(node.kind(), "const_item" | "static_item"))
        .then_some(NormalizedKind::Declaration)
    }

    fn async_callable_value(&self, node: Node<'_>) -> Option<bool> {
        match node.kind() {
            "function_item" | "function_signature_item" => {
                let mut cursor = node.walk();
                let modifiers = node
                    .children(&mut cursor)
                    .find(|child| child.kind() == "function_modifiers");
                Some(modifiers.is_some_and(|modifiers| {
                    let mut cursor = modifiers.walk();
                    modifiers
                        .children(&mut cursor)
                        .any(|modifier| modifier.kind() == "async")
                }))
            }
            "closure_expression" => {
                let mut cursor = node.walk();
                Some(
                    node.children(&mut cursor)
                        .any(|child| child.kind() == "async"),
                )
            }
            "async_block" => Some(true),
            _ => None,
        }
    }

    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        brokk_bifrost_core::analyzer::structural::spec::supports_kind_from_table(
            kind,
            &[
                NormalizedKind::Method,
                NormalizedKind::SyntaxError,
                NormalizedKind::ConcurrentSpawn,
            ],
            self.kind_table(),
        )
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &RUST_OCCURRENCE_ROLE_SUPPORT
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &DEEP_LEXICAL_ENVIRONMENT_SUPPORT_WITH_REJECTIONS
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &NO_MATERIALIZATION_SUPPORT
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &DEEP_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        // `use x as y` is an alias, `pub use` is a re-export, and a trait
        // member's impl item is an implementation peer.
        static SUPPORT: IdentityRouteSupport = DEEP_IDENTITY_AXES
            .supported_relation(RouteHopKind::Alias)
            .supported_relation(RouteHopKind::Import)
            .supported_relation(RouteHopKind::ReExport)
            .supported_relation(RouteHopKind::NestedOwner)
            .supported_relation(RouteHopKind::Implementation);
        &SUPPORT
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        rust_binding_activation(binder, scope)
    }

    fn binding_candidate_excluded(&self, binder: Node<'_>) -> bool {
        let Some(signature) = nearest_ancestor(binder, |kind| kind == "function_signature_item")
        else {
            return false;
        };
        let Some(parameters) = signature.child_by_field_name("parameters") else {
            return false;
        };
        // Only the signature's own formals are absent from CodeQL's local
        // Variable rows. A const-expression `let` inside a written type is a
        // real local and must retain its binder fact.
        let Some(parameter) = nearest_ancestor(binder, |kind| {
            matches!(kind, "parameter" | "self_parameter")
        }) else {
            return false;
        };
        let in_formal_list = parameter
            .parent()
            .is_some_and(|parent| parent.id() == parameters.id());
        let in_formal_pattern = if parameter.kind() == "self_parameter" {
            binder
                .parent()
                .is_some_and(|parent| parent.id() == parameter.id())
        } else {
            parameter
                .child_by_field_name("pattern")
                .is_some_and(|pattern| {
                    pattern.start_byte() <= binder.start_byte()
                        && binder.end_byte() <= pattern.end_byte()
                })
        };
        in_formal_list && in_formal_pattern
    }

    fn binding_candidate_verdict(
        &self,
        root: Node<'_>,
        source: &str,
        binder: Node<'_>,
    ) -> brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict {
        self.binding_candidate_verdicts(root, source, &[binder])[0]
    }

    fn binding_candidate_verdicts(
        &self,
        root: Node<'_>,
        source: &str,
        binders: &[Node<'_>],
    ) -> Vec<brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict> {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let mut index = crate::lexical_scope::RustStrictPatternIndex::default();
        binders
            .iter()
            .map(|&binder| {
                if !rust_binding_needs_strict_selection(binder) {
                    return BindingCandidateVerdict::Binding;
                }
                match index.classify(root, source, binder) {
                    crate::lexical_scope::RustPatternName::Binding => {
                        BindingCandidateVerdict::Binding
                    }
                    crate::lexical_scope::RustPatternName::ValueItem => {
                        BindingCandidateVerdict::ValueItem
                    }
                    crate::lexical_scope::RustPatternName::Unknown => BindingCandidateVerdict::Open,
                }
            })
            .collect()
    }

    fn logical_binding_anchor(&self, binder: Node<'_>, source: &str) -> Option<(usize, usize)> {
        let anchor = crate::binding_identity::rust_binding_anchor(binder, source)?;
        Some((anchor.start_byte, anchor.end_byte))
    }

    fn logical_binding_anchors(
        &self,
        binders: &[Node<'_>],
        source: &str,
    ) -> Vec<Option<(usize, usize)>> {
        let Some(first) = binders.first() else {
            return Vec::new();
        };
        let mut root = *first;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        crate::binding_identity::rust_binding_anchors(root, source, binders)
            .0
            .into_iter()
            .map(|anchor| anchor.map(|anchor| (anchor.start_byte, anchor.end_byte)))
            .collect()
    }

    fn logical_binding_anchor_checked(
        &self,
        binder: Node<'_>,
        source: &str,
    ) -> Result<
        Option<(usize, usize)>,
        brokk_bifrost_core::analyzer::structural::spec::BindingWorkLimit,
    > {
        crate::binding_identity::rust_binding_anchor_checked(binder, source)
            .map(|answer| answer.map(|anchor| (anchor.start_byte, anchor.end_byte)))
    }

    fn logical_binding_anchors_checked(
        &self,
        binders: &[Node<'_>],
        source: &str,
    ) -> Vec<
        Result<
            Option<(usize, usize)>,
            brokk_bifrost_core::analyzer::structural::spec::BindingWorkLimit,
        >,
    > {
        let Some(first) = binders.first() else {
            return Vec::new();
        };
        let mut root = *first;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        crate::binding_identity::rust_binding_anchors_checked(root, source, binders)
            .0
            .into_iter()
            .map(|answer| {
                answer.map(|answer| answer.map(|anchor| (anchor.start_byte, anchor.end_byte)))
            })
            .collect()
    }

    fn binding_syntax(
        &self,
        binder: Node<'_>,
    ) -> Option<brokk_bifrost_core::analyzer::structural::spec::BindingSyntax> {
        crate::binding_identity::rust_binding_syntax(binder)
    }

    fn qualified_path_root<'tree>(&self, token: Node<'tree>) -> Option<Node<'tree>> {
        qualified_path_chain_root(token, RUST_PATH_CHAIN)
    }

    fn path_segment_tokens<'tree>(&self, root: Node<'tree>) -> Vec<Node<'tree>> {
        linear_chain_tokens(root, RUST_PATH_CHAIN, &["generic_type", "generic_function"])
    }

    fn segment_generic_arity(&self, token: Node<'_>) -> Option<u32> {
        spelled_generic_arity(
            token,
            RUST_PATH_CHAIN,
            &["generic_type", "generic_function"],
        )
    }

    /// Rust consumes an import without spelling its name in one way: a `use`
    /// can name a trait, and a trait is brought into scope for its *methods*,
    /// so `use std::io::Write;` followed by `file.write_all(..)` spells the
    /// method and never the trait. Every kind listed here is one whose uses
    /// spell the imported name.
    ///
    /// An attributed declaration is unknown rather than ordinary:
    /// [`outer_attributes`] reads the grammar's grouped layout only, a
    /// procedural macro declaration looks like a function, and an attribute
    /// macro can transform the declaration that follows it. Neither is a
    /// source-backed proof without expansion. A trait, a module, a `use` alias
    /// and every other form are unknown here for the same reason: absence of a
    /// positive fact, not a negative one.
    fn declaration_ambient_use(&self, node: Node<'_>) -> Option<AmbientUseRole> {
        if outer_attributes(node).next().is_some() {
            return None;
        }
        matches!(
            node.kind(),
            "struct_item"
                | "enum_item"
                | "union_item"
                | "function_item"
                | "const_item"
                | "static_item"
        )
        .then_some(AmbientUseRole::NotAmbient)
    }

    fn indirection_relation(
        &self,
        token: Node<'_>,
        _source: &str,
        _surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        let declaration = nearest_ancestor(token, |kind| kind == "use_declaration")?;
        let mut cursor = declaration.walk();
        let reexports = declaration
            .children(&mut cursor)
            .any(|child| child.kind() == "visibility_modifier");
        Some(if reexports {
            RouteHopKind::ReExport
        } else {
            RouteHopKind::Import
        })
    }

    /// `r#type` is the identifier `type` wearing the raw-identifier escape the
    /// lexer already accepted as one token.
    fn decode_spelling(&self, raw: &str) -> Option<String> {
        raw.strip_prefix("r#").map(str::to_owned)
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        if let Some(role) = rust_occurrence_role(node) {
            // Bare match/let-condition patterns and `&C` need lexical
            // selection before their occurrence class can be published.
            let ambiguous_pattern = rust_occurrence_needs_binding_verdict(node, role);
            if ambiguous_pattern {
                match sink
                    .binding_candidate_verdict_at(node.id())
                    .unwrap_or(brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Open)
                {
                    brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Binding => {
                        sink.occurrence_role(node, OccurrenceRole::Binder);
                    }
                    brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::ValueItem => {
                        sink.occurrence_role(node, OccurrenceRole::PatternPosition);
                    }
                    brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Open => {
                        // The paired roles are a query-time completeness gap:
                        // either a binding or a matched value item may exist.
                        sink.occurrence_role(node, OccurrenceRole::Binder);
                        sink.occurrence_role(node, OccurrenceRole::PatternPosition);
                    }
                }
            } else {
                sink.occurrence_role(node, role);
            }
        }
        match kind {
            NormalizedKind::Decorator => {
                let name = if node.kind() == "attribute" {
                    first_named_child(node)
                } else {
                    expression_name_node(node)
                };
                if let Some(name) = name {
                    sink.set_name(name);
                }
                if node.kind() == "attribute"
                    && let Some(value) = node.child_by_field_name("value")
                {
                    sink.role(Role::Arg, value);
                }
                if node.kind() == "attribute"
                    && let Some(arguments) = node.child_by_field_name("arguments")
                {
                    attach_attribute_arguments(sink, arguments);
                }
                if node.kind() == "identifier"
                    && let Some(module) = derive_path_module(node)
                {
                    sink.role_named(Role::Module, module, module);
                }
            }
            NormalizedKind::Declaration if node.kind() == "field_declaration" => {
                if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(name);
                }
                attach_outer_attribute_decorators(sink, node);
            }
            NormalizedKind::Call | NormalizedKind::ConcurrentSpawn => {
                if node.kind() == "macro_invocation" {
                    let source = sink.source();
                    if let Some(macro_name) = node.child_by_field_name("macro") {
                        attach_terminal_callee(
                            sink,
                            macro_name,
                            terminal_callee_leaf(macro_name, callee_spine_step),
                        );
                        attach_scoped_receiver(sink, macro_name);
                    }
                    let modeled_sink =
                        rust_modeled_sink_macro_layout(node, source).and_then(|layout| {
                            let arguments = if layout.owner == "alloc" {
                                crate::format_args::rust_vec_macro_arguments(node, source)
                                    .map(crate::format_args::RustVecMacroArguments::into_operands)
                            } else {
                                crate::format_args::rust_format_macro_arguments(node, source)
                            }
                            .ok()?;
                            Some((layout, arguments))
                        });
                    if let Some((layout, arguments)) = modeled_sink {
                        if layout.owner == "alloc" {
                            for argument in &arguments {
                                if !sink.should_continue() {
                                    break;
                                }
                                attach_macro_operand(
                                    sink,
                                    node,
                                    Span {
                                        start_byte: argument.range.start_byte,
                                        end_byte: argument.range.end_byte,
                                    },
                                );
                            }
                        }
                        for role in layout.arguments {
                            if !sink.should_continue() {
                                break;
                            }
                            use crate::format_args::RustMacroRuntimeArgument;
                            let written_index = match *role {
                                RustMacroRuntimeArgument::Message { first_operand }
                                | RustMacroRuntimeArgument::OptionalMessage { first_operand } => {
                                    Some(first_operand)
                                }
                                RustMacroRuntimeArgument::BorrowedOperand(index) => Some(index),
                                RustMacroRuntimeArgument::DebugOperand => Some(0),
                                RustMacroRuntimeArgument::LogMessage => {
                                    arguments.iter().position(|argument| {
                                        argument.role
                                            == Some(
                                                crate::macro_matcher::RustLogOperandRole::Format,
                                            )
                                    })
                                }
                                RustMacroRuntimeArgument::LogOperand(role) => arguments
                                    .iter()
                                    .position(|argument| argument.role == Some(role)),
                                RustMacroRuntimeArgument::AssertionKind
                                | RustMacroRuntimeArgument::Synthetic
                                | RustMacroRuntimeArgument::LogKeyValues => None,
                            };
                            // Synthetic arguments without written operands stay
                            // anchored to their invocation.
                            let range = written_index
                                .and_then(|index| arguments.get(index))
                                .map_or(node.byte_range(), |argument| {
                                    argument.range.start_byte..argument.range.end_byte
                                });
                            attach_macro_operand(
                                sink,
                                node,
                                Span {
                                    start_byte: range.start,
                                    end_byte: range.end,
                                },
                            );
                        }
                    } else if let Some(arguments) = macro_arguments(node) {
                        for index in 0..arguments.named_child_count() {
                            if !sink.should_continue() {
                                break;
                            }
                            let Some(argument) = arguments.named_child(index) else {
                                continue;
                            };
                            if matches!(argument.kind(), "line_comment" | "block_comment") {
                                continue;
                            }
                            let argument = unwrap_attributes(argument);
                            sink.argument_maybe_named(
                                argument,
                                expression_name_node(argument),
                                false,
                            );
                        }
                    }
                } else if let Some(function) = node.child_by_field_name("function") {
                    // Transparently unwrap parenthesized path/generic targets such
                    // as `(foo::bar)()` or `(foo::<T>)()`, while preserving the
                    // syntax distinction between `value.field()` and `(value.field)()`.
                    let target_for_path = {
                        let unwrapped = rust_receiver_operand(function);
                        if matches!(
                            call_function_target(unwrapped).kind(),
                            "identifier" | "scoped_identifier" | "scoped_type_identifier"
                        ) || unwrapped.kind() == "generic_function"
                        {
                            unwrapped
                        } else {
                            function
                        }
                    };
                    attach_terminal_callee(
                        sink,
                        target_for_path,
                        terminal_callee_leaf(target_for_path, callee_spine_step),
                    );
                    attach_call_type_arguments(sink, target_for_path);
                    if let Some((receiver, _member)) = rust_method_call_parts(function) {
                        attach_rust_role(sink, Role::Receiver, receiver, expression_name_node);
                    }
                    attach_scoped_receiver(sink, call_function_target(target_for_path));
                }
                if node.kind() != "macro_invocation"
                    && let Some(arguments) = node.child_by_field_name("arguments")
                {
                    for index in 0..arguments.named_child_count() {
                        if !sink.should_continue() {
                            break;
                        }
                        let Some(argument) = arguments.named_child(index) else {
                            continue;
                        };
                        if matches!(argument.kind(), "line_comment" | "block_comment") {
                            continue;
                        }
                        let argument = unwrap_attributes(argument);
                        sink.argument_maybe_named(argument, expression_name_node(argument), false);
                    }
                }
            }
            NormalizedKind::FieldAccess => {
                if let Some(field) = node.child_by_field_name("field") {
                    sink.set_name(field);
                    sink.role_named(Role::Field, field, field);
                }
                if let Some(value) = node.child_by_field_name("value") {
                    attach_rust_role(sink, Role::Object, value, expression_name_node);
                }
            }
            NormalizedKind::Function
            | NormalizedKind::Method
            | NormalizedKind::Class
            | NormalizedKind::Module
            | NormalizedKind::Declaration => {
                if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(name);
                }
                attach_outer_attribute_decorators(sink, node);
                if matches!(node.kind(), "mod_item" | "function_item" | "trait_item")
                    && let Some(body) = node.child_by_field_name("body")
                {
                    attach_inner_attribute_decorators(sink, body);
                }
            }
            NormalizedKind::Parameter => {
                if let Some(name) = rust_parameter_label_node(node) {
                    sink.set_name(name);
                }
                attach_outer_attribute_decorators(sink, node);
            }
            NormalizedKind::Lambda => {
                attach_outer_attribute_decorators(sink, node);
            }
            NormalizedKind::Assignment => match node.kind() {
                "const_item" | "static_item" => {
                    attach_operator_role(sink, node, &["="], Some);
                    attach_outer_attribute_decorators(sink, node);
                    if let Some(name) = node.child_by_field_name("name") {
                        sink.role_named(Role::Left, name, name);
                        sink.set_name(name);
                    }
                    if let Some(value) = node.child_by_field_name("value") {
                        attach_rust_role(sink, Role::Right, value, expression_name_node);
                    }
                }
                "let_declaration" => {
                    attach_operator_role(sink, node, &["="], Some);
                    if let Some(pattern) = node.child_by_field_name("pattern") {
                        attach_rust_role(sink, Role::Left, pattern, expression_name_node);
                        add_rust_let_pattern_names(sink, pattern);
                    }
                    if let Some(value) = node.child_by_field_name("value") {
                        attach_rust_role(sink, Role::Right, value, expression_name_node);
                    }
                }
                "assignment_expression" | "compound_assignment_expr" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        attach_rust_role(sink, Role::Left, left, expression_name_node);
                    }
                    if let Some(right) = node.child_by_field_name("right") {
                        attach_rust_role(sink, Role::Right, right, expression_name_node);
                    }
                    // A compound assignment names its operator; a plain one
                    // spells `=` as an anonymous token.
                    attach_operator_role(sink, node, &["="], Some);
                }
                _ => {}
            },
            NormalizedKind::Import => {
                attach_outer_attribute_decorators(sink, node);
                if let Some(argument) = node.child_by_field_name("argument") {
                    attach_use_module(sink, argument);
                }
            }
            NormalizedKind::Identifier => match expression_name_node(node) {
                Some(name) => sink.set_name(name),
                None => sink.set_name(node),
            },
            NormalizedKind::ForLoop => {
                if let Some(value) = node.child_by_field_name("value") {
                    attach_rust_role(sink, Role::Iterable, value, expression_name_node);
                }
            }
            NormalizedKind::CollectionLiteral => {
                // `[x; n]` repeat syntax spells a length operand, not an
                // element list, and its run-time size can be anything, so it
                // deliberately gets no element edges: with zero `elements`
                // edges it can never satisfy an at-least-one-element arity
                // bound, which is how the origin-shape assert asks.
                if node.child_by_field_name("length").is_some() {
                    return;
                }
                for index in 0..node.named_child_count() {
                    let Some(child) = node.named_child(index) else {
                        continue;
                    };
                    if matches!(
                        child.kind(),
                        "attributes" | "line_comment" | "block_comment"
                    ) {
                        continue;
                    }
                    attach_rust_role(sink, Role::Element, child, expression_name_node);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
#[cfg(test)]
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;

#[test]
fn structural_role_stops_when_occurrence_id_is_unrepresentable() {
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceOccurrenceId, SourceOccurrenceProvenance, SourceOccurrenceSink,
    };
    use brokk_bifrost_core::analyzer::structural::spec::RoleSinkStop;

    struct FullSourceArena;
    impl SourceOccurrenceSink for FullSourceArena {
        fn intern_node(&mut self, _: Node<'_>) -> SourceOccurrenceId {
            unreachable!("the fallible insertion is used")
        }

        fn try_intern_node(&mut self, _: Node<'_>) -> Option<SourceOccurrenceId> {
            None
        }

        fn intern_subspan_bytes(
            &mut self,
            _: usize,
            _: usize,
            _: SourceOccurrenceProvenance,
        ) -> SourceOccurrenceId {
            unreachable!("no span is inserted")
        }
    }

    let source = "fn f() {}";
    let tree = parse_rust_tree_for_test(source).unwrap();
    let parents = ParentIndex::new(tree.root_node());
    let mut facts = FullSourceArena;
    let mut sink = RoleSink::new(source, &mut facts, 32, None, &parents);
    sink.role(Role::Element, tree.root_node());
    let (_, _, roles, _, _, stop) = sink.into_parts();
    assert!(roles.is_empty());
    assert_eq!(stop, Some(RoleSinkStop::IndexOverflow));
}

#[test]
fn collection_elements_exclude_attributes_and_target_expression_payloads() {
    for source in [
        "fn f() { let values = [#[Marker] first(), second()]; }",
        "fn f() { let values = (#[Marker] first(), second()); }",
    ] {
        let tree = parse_rust_tree_for_test(source).expect("Rust tree");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let mut facts = PrimarySourceFactCollector::new(source);
        let mut collection = None;
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "array_expression" | "tuple_expression") {
                collection = Some(node);
            }
            if node.kind() == "call_expression" {
                calls.push((node.start_byte(), node.id()));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        calls.sort_unstable();
        let parents = ParentIndex::new(tree.root_node());
        let mut sink = RoleSink::new(source, &mut facts, 32, None, &parents);
        RUST_STRUCTURAL_SPEC.extract(
            collection.unwrap(),
            NormalizedKind::CollectionLiteral,
            &mut sink,
        );
        let (_, _, roles, _, _, stop) = sink.into_parts();
        assert_eq!(stop, None);
        assert_eq!(
            roles.iter().map(|role| role.role).collect::<Vec<_>>(),
            [Role::Element, Role::Element]
        );
        assert_eq!(
            roles
                .iter()
                .map(
                    |role| &source[facts.occurrence(role.occurrence).range.start_byte
                        ..facts.occurrence(role.occurrence).range.end_byte]
                )
                .collect::<Vec<_>>(),
            ["first()", "second()"]
        );
        assert_eq!(
            roles
                .iter()
                .map(|role| match role.target {
                    brokk_bifrost_core::analyzer::structural::spec::PendingRoleTargetKind::Node(
                        id,
                    ) => id,
                    brokk_bifrost_core::analyzer::structural::spec::PendingRoleTargetKind::Span(
                        _,
                    ) => panic!("call argument has a node target"),
                })
                .collect::<Vec<_>>(),
            calls.into_iter().map(|(_, id)| id).collect::<Vec<_>>()
        );
    }
}

#[cfg(test)]
mod binding_activation_tests {
    use super::{
        RUST_STRUCTURAL_SPEC, nearest_ancestor, node_range, parse_rust_tree_for_test,
        rust_binding_activation, rust_occurrence_needs_binding_verdict, rust_occurrence_role,
    };
    use brokk_bifrost_core::analyzer::Range;
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Node;

    fn nodes_of_kind<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
        let mut found = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == kind {
                found.push(node);
            }
            for index in (0..node.named_child_count()).rev() {
                stack.push(node.named_child(index).expect("named child"));
            }
        }
        found.sort_unstable_by_key(|node| node.start_byte());
        found
    }

    #[test]
    fn method_name_certificate_requires_primary_valid_method_syntax() {
        for (expression, expected) in [
            ("x.m()", true),
            ("(x).m()", true),
            ("x.m::<T>()", true),
            ("x.r#try()", true),
            ("(x.m)()", false),
            ("T::m()", false),
            ("<T as Tr>::m()", false),
            ("m()", false),
            ("m::<T>()", false),
            ("x.m(@)", false),
        ] {
            let source = format!("fn f() {{ {expression}; }}");
            let tree = parse_rust_tree_for_test(&source).unwrap();
            let root = tree.root_node();
            let context = RUST_STRUCTURAL_SPEC.call_site_context(root, &source);
            let call = nodes_of_kind(root, "call_expression")[0];
            if expression == "x.m(@)" {
                assert!(call.has_error(), "{}", root.to_sexp());
            }
            let certified = RUST_STRUCTURAL_SPEC
                .call_site_facts(call, &source, &context)
                .is_some_and(|facts| facts.callee_name_fixed_by_method_syntax);
            assert_eq!(certified, expected, "{expression}: {}", root.to_sexp());
            // A separate tree with identical bytes is not the primary tree.
            let operand = parse_rust_tree_for_test(&source).unwrap();
            let embedded_call = nodes_of_kind(operand.root_node(), "call_expression")[0];
            assert!(
                !RUST_STRUCTURAL_SPEC
                    .call_site_facts(embedded_call, &source, &context)
                    .is_some_and(|facts| facts.callee_name_fixed_by_method_syntax)
            );
        }
    }

    #[test]
    #[hardwon("eea67f995994: while-let pattern binders use the grammar body field")]
    fn let_condition_activation_uses_owner_specific_body_field() {
        let source = concat!(
            "fn run(first: Option<i32>, second: Option<i32>) {\n",
            "    if let Some(value) = first {\n",
            "        let _ = value;\n",
            "    } else {\n",
            "        let _ = first;\n",
            "    }\n",
            "    while let Some(value) = second {\n",
            "        let _ = value;\n",
            "        break;\n",
            "    }\n",
            "    if let Some(guarded) = first && guarded > 0 {\n",
            "        let _ = guarded;\n",
            "    }\n",
            "}\n",
        );
        let tree = parse_rust_tree_for_test(source).expect("Rust tree");
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let scope = Range {
            start_byte: root.start_byte(),
            end_byte: root.end_byte(),
            start_line: root.start_position().row + 1,
            end_line: root.end_position().row + 1,
        };
        let conditions = nodes_of_kind(root, "let_condition");
        assert_eq!(conditions.len(), 3);

        for condition in conditions {
            let owner = nearest_ancestor(condition, |kind| {
                matches!(kind, "if_expression" | "while_expression")
            })
            .expect("let condition owner");
            let body = match owner.kind() {
                "if_expression" => owner
                    .child_by_field_name("consequence")
                    .expect("if consequence field"),
                "while_expression" => owner.child_by_field_name("body").expect("while body field"),
                _ => unreachable!("unexpected let condition owner: {}", owner.kind()),
            };
            let pattern = condition
                .child_by_field_name("pattern")
                .expect("let condition pattern");
            let binder = nodes_of_kind(pattern, "identifier")
                .into_iter()
                .next()
                .expect("pattern binder");

            let activation = rust_binding_activation(binder, scope).expect("binding activation");
            assert_eq!(activation.activation.start_byte, condition.end_byte());
            assert_eq!(activation.activation.end_byte, body.end_byte());
            if &source[binder.byte_range()] == "guarded" {
                let guard_use = source.find("guarded > 0").unwrap();
                assert!(activation.activation.start_byte <= guard_use);
                assert!(guard_use < activation.activation.end_byte);
            }
        }
    }

    #[test]
    fn trait_signature_parameters_are_not_value_bindings() {
        let source = "trait T { fn declared(&self, unused: i32); fn defined(&self, live: i32) { let _ = live; } }";
        let tree = parse_rust_tree_for_test(source).expect("Rust tree");
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let scope = node_range(root);
        let parameters = nodes_of_kind(root, "parameter");
        assert_eq!(parameters.len(), 2);
        let names: Vec<_> = parameters
            .iter()
            .map(|parameter| {
                let pattern = parameter.child_by_field_name("pattern").unwrap();
                let name = &source[pattern.byte_range()];
                (name, rust_binding_activation(pattern, scope).is_some())
            })
            .collect();
        assert_eq!(names, [("unused", false), ("live", true)]);
    }

    #[test]
    #[hardwon("#10389: bodyless trait signatures exclude only their own formals")]
    fn trait_signature_const_expression_local_is_not_excluded() {
        let source =
            "trait T { fn f(x: [u8; { let n = 1; let _c = |nested: usize| nested; n }]); }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let identifiers = nodes_of_kind(root, "identifier");
        let binder = |name: &str| {
            identifiers
                .iter()
                .copied()
                .find(|node| &source[node.byte_range()] == name)
                .unwrap()
        };
        assert!(RUST_STRUCTURAL_SPEC.binding_candidate_excluded(binder("x")));
        assert!(!RUST_STRUCTURAL_SPEC.binding_candidate_excluded(binder("n")));
        assert!(!RUST_STRUCTURAL_SPEC.binding_candidate_excluded(binder("nested")));
    }

    #[test]
    #[hardwon("#10389: reference parameter patterns retain irrefutable binders")]
    fn reference_parameter_patterns_are_bindings_unless_a_value_item_wins() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const X: i32 = 0; fn f(&x: &i32, &(a, b): &(i32, i32), &X: &i32) {} fn g() { let _closure = |&y: &i32| y; }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        for (name, expected) in [
            ("x", BindingCandidateVerdict::Binding),
            ("a", BindingCandidateVerdict::Binding),
            ("b", BindingCandidateVerdict::Binding),
            ("y", BindingCandidateVerdict::Binding),
            ("X", BindingCandidateVerdict::ValueItem),
        ] {
            let binder = nodes_of_kind(root, "identifier")
                .into_iter()
                .find(|node| {
                    &source[node.byte_range()] == name
                        && nearest_ancestor(*node, |kind| kind == "reference_pattern").is_some()
                })
                .expect(name);
            assert_eq!(
                RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, binder),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    #[hardwon("#10389: shorthand field pattern selects a visible constant")]
    fn shorthand_field_pattern_checks_lexical_value_items() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source =
            "const X: i32 = 0; struct P { X: i32 } fn f(p: P) { match p { P { X } => {} } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let binder = nodes_of_kind(root, "shorthand_field_identifier")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, binder),
            BindingCandidateVerdict::ValueItem
        );
    }

    #[test]
    #[hardwon("#10389: bare or alternatives are binder candidates with one anchor")]
    fn bare_or_alternatives_have_binding_roles_and_one_anchor() {
        let source = "fn f(v: i32) { match v { x | x => { let _ = x; } } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let alternatives: Vec<_> = nodes_of_kind(root, "identifier")
            .into_iter()
            .filter(|node| node.parent().is_some_and(|p| p.kind() == "or_pattern"))
            .collect();
        assert_eq!(alternatives.len(), 2);
        let context = RUST_STRUCTURAL_SPEC.call_site_context(root, source);
        for alternative in &alternatives {
            assert_eq!(
                rust_occurrence_role(*alternative),
                Some(OccurrenceRole::Binder)
            );
            assert_eq!(
                context.binding_candidate_verdict_at(alternative.id()),
                Some(brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Binding)
            );
        }
        let anchors = RUST_STRUCTURAL_SPEC.logical_binding_anchors(&alternatives, source);
        assert_eq!(anchors[0], anchors[1]);
        assert!(anchors[0].is_some());
    }

    #[test]
    #[hardwon("#10389: bare or-pattern constants and globs keep honest verdicts")]
    fn bare_or_alternatives_respect_value_items_and_open_imports() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        for (prefix, expected) in [
            ("const MAX: i32 = 1;", BindingCandidateVerdict::ValueItem),
            ("use dep::*;", BindingCandidateVerdict::Open),
        ] {
            let source = format!("{prefix} fn f(v: i32) {{ match v {{ MAX | MAX => () }} }}");
            let tree = parse_rust_tree_for_test(&source).unwrap();
            let root = tree.root_node();
            let alternatives: Vec<_> = nodes_of_kind(root, "identifier")
                .into_iter()
                .filter(|node| node.parent().is_some_and(|p| p.kind() == "or_pattern"))
                .collect();
            assert_eq!(alternatives.len(), 2);
            for alternative in alternatives {
                assert_eq!(
                    RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, &source, alternative),
                    expected
                );
            }
        }
    }

    #[test]
    #[hardwon("#10389: nested refutable identifiers select value items or stay Open")]
    fn nested_refutable_identifiers_check_lexical_items() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const MAX: i32 = 1; fn f(v: Option<i32>, pair: (i32, i32)) { match v { Some(MAX) => (), Some(x) => () } match pair { (MAX, x) => () } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let context = RUST_STRUCTURAL_SPEC.call_site_context(root, source);
        let patterns: Vec<_> = nodes_of_kind(root, "identifier")
            .into_iter()
            .filter(|node| nearest_ancestor(*node, |kind| kind == "match_pattern").is_some())
            .collect();
        let max: Vec<_> = patterns
            .iter()
            .copied()
            .filter(|node| &source[node.byte_range()] == "MAX")
            .collect();
        assert_eq!(max.len(), 2);
        for node in max {
            assert_eq!(
                RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, node),
                BindingCandidateVerdict::ValueItem
            );
            assert_eq!(
                context.binding_candidate_verdict_at(node.id()),
                Some(BindingCandidateVerdict::ValueItem)
            );
        }
        let x: Vec<_> = patterns
            .iter()
            .copied()
            .filter(|node| &source[node.byte_range()] == "x")
            .collect();
        assert_eq!(x.len(), 2);
        for node in x {
            assert_eq!(
                RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, node),
                BindingCandidateVerdict::Binding
            );
            assert_eq!(
                context.binding_candidate_verdict_at(node.id()),
                Some(BindingCandidateVerdict::Binding)
            );
        }
    }

    // The Rust unused-variable binding-facts fixture, copied here because this
    // crate is public and the shared fixture tree is not.
    const UNUSED_VARIABLE_BINDERS: &str = r#"#![allow(dead_code, unused_variables, unused_assignments)]

fn plain(used_parameter: i32, unused_parameter: i32) {
    let unused_uninitialized: i32;
    let initialized = 1;
    let _ignored: i32;
    let used = used_parameter;
    let used = used + 1;
    let assigned: i32;
    assigned = 2;
    let _ = (used, assigned);
}

fn closure_parameters() {
    let closure = |used_closure: i32, unused_closure: i32| {
        let _ = used_closure;
    };
    let _ = closure;
}

fn patterns(input: Option<(i32, i32)>, values: Vec<i32>) {
    if let Some((if_used, if_unused)) = input {
        let _ = if_used;
    }
    for loop_unused in values {
        let nested = 1;
        let _ = nested;
    }
    match input {
        Some((match_used, match_unused)) => {
            let _ = match_used;
        }
        None => {}
    }
}

enum Either {
    A(i32),
    B(i32),
}

fn or_pattern(value: Either) {
    match value {
        Either::A(or_unused) | Either::B(or_unused) => {}
    }
}

fn initializer_shapes(value: Option<(i32, i32)>) {
    let (destructured_left, destructured_right) = (1, 2);
    let Some(let_else_name) = value else { return };
    if let Some((if_left, if_right)) = value {}
    if let if_whole = 1 {}
    while let Some(while_name) = value {
        break;
    }
    while let while_whole = 1 {
        break;
    }
}

fn shadowing() {
    let shadowed: i32;
    {
        let shadowed = 1;
        let _ = shadowed;
    }
}

fn captures() {
    let captured = 1;
    let closure = || captured;
    let _ = closure;
}

fn binding_modes() {
    let source = 1;
    let ref by_ref = source;
    let ref mut by_ref_mut = source;
    let _x: i32;
}

struct Receiver;

impl Receiver {
    fn method(&self, method_unused: i32) {}
}

fn exclusion_shapes(value: Option<i32>) {
    match value {
        Some(UPPERCASE_ARM) => {}
        None => {}
    }
    match value {
        NESTED_UPPERCASE | NESTED_UPPERCASE => {}
    }
    let before_todo: i32;
    todo!();
}

macro_rules! use_value {
    ($name:ident) => {
        let _ = $name;
    };
}

macro_rules! make_binding {
    () => {
        let macro_binder: i32;
    };
}

fn macro_access() {
    let macro_value = 1;
    use_value!(macro_value);
    make_binding!();
}
"#;

    #[test]
    #[hardwon("#10389: batched Rust binder selection preserves per-node verdicts")]
    fn batch_binding_verdicts_match_per_node_fixture_answers() {
        for source in [
            UNUSED_VARIABLE_BINDERS,
            "const C: i32 = 1; struct P { C: i32 } fn f(v: P) { match v { P { C } => {} } }",
            "const C: i32 = 1; fn f(v: i32) { use dep::*; match v { C => {}, x => {} } }",
            "fn f(&x: &i32, &(a, b): &(i32, i32)) { let _ = (x, a, b); }",
            "use dep::x; fn f(x: i32) { let x = 1; let _ = x; }",
            "const C: i32 = 0; use dep::*; fn f(C: i32) { let C = 1; for C in [] {} let _ = |C| C; }",
        ] {
            let tree = parse_rust_tree_for_test(source).unwrap();
            let root = tree.root_node();
            let binders: Vec<_> = nodes_of_kind(root, "identifier")
                .into_iter()
                .chain(nodes_of_kind(root, "shorthand_field_identifier"))
                .filter(|node| rust_occurrence_role(*node) == Some(OccurrenceRole::Binder))
                .collect();
            let batch = RUST_STRUCTURAL_SPEC.binding_candidate_verdicts(root, source, &binders);
            let per_node: Vec<_> = binders
                .iter()
                .map(|binder| RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, *binder))
                .collect();
            assert_eq!(batch, per_node, "{source}");
            let extraction_context = RUST_STRUCTURAL_SPEC.call_site_context(root, source);
            for (&binder, &verdict) in binders.iter().zip(&per_node) {
                if rust_occurrence_needs_binding_verdict(binder, OccurrenceRole::Binder) {
                    assert_eq!(
                        extraction_context.binding_candidate_verdict_at(binder.id()),
                        Some(verdict),
                        "{source}"
                    );
                } else {
                    assert_eq!(verdict, brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Binding);
                    assert_eq!(
                        extraction_context.binding_candidate_verdict_at(binder.id()),
                        None,
                        "irrefutable binders must bypass strict selection: {source}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#10389: strict Rust pattern scope scans grow linearly with functions")]
    fn strict_pattern_scope_index_scans_file_once_for_many_functions() {
        let mut source = String::new();
        for index in 0..128 {
            use std::fmt::Write as _;
            writeln!(
                source,
                "fn f{index}(v: i32) {{ match v {{ x{index} => () }} }}"
            )
            .unwrap();
        }
        let tree = parse_rust_tree_for_test(&source).unwrap();
        let root = tree.root_node();
        let binders: Vec<_> = nodes_of_kind(root, "identifier")
            .into_iter()
            .filter(|node| {
                node.parent()
                    .is_some_and(|parent| parent.kind() == "match_pattern")
            })
            .collect();
        assert_eq!(binders.len(), 128);
        let mut index = crate::lexical_scope::RustStrictPatternIndex::default();
        for binder in binders {
            assert_eq!(
                index.classify(root, &source, binder),
                crate::lexical_scope::RustPatternName::Binding
            );
        }
        assert_eq!(index.source_file_scans, 1);
        assert!(index.scope_scans <= 128 * 16, "{}", index.scope_scans);
    }

    #[test]
    #[hardwon("#10389: Rust binding prewalk honors cancellation and fact budget")]
    fn binding_context_preparation_stops_before_unbounded_scan() {
        use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop;
        let source = (0..128)
            .map(|i| format!("fn f{i}(v: i32) {{ match v {{ x{i} => () }} }}"))
            .collect::<Vec<_>>()
            .join("\n");
        let tree = parse_rust_tree_for_test(&source).unwrap();
        let token = brokk_bifrost_core::CancellationToken::new();
        token.cancel();
        assert!(matches!(
            RUST_STRUCTURAL_SPEC.call_site_context_limited(
                tree.root_node(),
                &source,
                usize::MAX,
                Some(&token)
            ),
            Err(StructuralFactCollectorStop::Cancelled)
        ));
        assert!(
            RUST_STRUCTURAL_SPEC
                .call_site_context_limited(tree.root_node(), &source, 10, None)
                .is_ok()
        );
        let huge = (0..16_000)
            .map(|i| format!("fn f{i}(v: i32) {{ match v {{ x{i} => () }} }}"))
            .collect::<Vec<_>>()
            .join("\n");
        let huge_tree = parse_rust_tree_for_test(&huge).unwrap();
        let context = RUST_STRUCTURAL_SPEC
            .call_site_context_limited(huge_tree.root_node(), &huge, 10, None)
            .unwrap();
        let unbounded_context = RUST_STRUCTURAL_SPEC
            .call_site_context_limited(huge_tree.root_node(), &huge, usize::MAX, None)
            .unwrap();
        let first = nodes_of_kind(huge_tree.root_node(), "identifier")
            .into_iter()
            .find(|node| &huge[node.byte_range()] == "x0")
            .unwrap();
        assert_eq!(
            context.binding_candidate_verdict_at(first.id()),
            Some(brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict::Binding)
        );
        assert_eq!(
            context.binding_candidate_verdict_at(first.id()),
            unbounded_context.binding_candidate_verdict_at(first.id())
        );
    }

    #[test]
    fn shorthand_field_and_bare_arm_are_binder_candidates() {
        let source = "struct Point { y: i32 } fn f(point: Point) { match point { Point { y } => (), E::Variant => (), p => () } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let shorthand = nodes_of_kind(root, "shorthand_field_identifier");
        assert_eq!(shorthand.len(), 1);
        assert_eq!(
            rust_occurrence_role(shorthand[0]),
            Some(OccurrenceRole::Binder)
        );
        let bare = nodes_of_kind(root, "identifier")
            .into_iter()
            .find(|node| {
                &source[node.byte_range()] == "p"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "match_pattern")
            })
            .unwrap();
        assert_eq!(rust_occurrence_role(bare), Some(OccurrenceRole::Binder));
        let variant = nodes_of_kind(root, "identifier")
            .into_iter()
            .find(|node| &source[node.byte_range()] == "Variant")
            .unwrap();
        assert_eq!(
            rust_occurrence_role(variant),
            Some(OccurrenceRole::PatternPosition)
        );
    }

    #[test]
    #[hardwon("#10389: qualified Rust variant patterns retain references inside wrappers")]
    fn qualified_variant_patterns_are_references_and_bare_names_are_binders() {
        let source = "enum E { A, B } fn f(v: E, r: &E) { match r { &E::A => {}, &E::B => {}, &x => {} } match v { E::A | E::B => {}, a | b => {} } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        for node in nodes_of_kind(root, "identifier") {
            let text = &source[node.byte_range()];
            if matches!(text, "A" | "B") && node.start_byte() > source.find("match r").unwrap() {
                assert_eq!(
                    rust_occurrence_role(node),
                    Some(OccurrenceRole::PatternPosition),
                    "{text}"
                );
            }
            if matches!(text, "x" | "a" | "b") {
                assert_eq!(
                    rust_occurrence_role(node),
                    Some(OccurrenceRole::Binder),
                    "{text}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#10389: local test-module glob preserves built-in test only when proven")]
    fn local_test_glob_checks_parent_exports() {
        for (parent, expected) in [
            ("", "rust_body_preserving_attribute"),
            ("use tokio::*;", "rust_opaque_attribute"),
            ("macro_rules! test { () => {} }", "rust_opaque_attribute"),
        ] {
            let source = format!(
                "{parent} mod tests {{ use super::*; #[test] fn t() {{ let unused = 1; }} }}"
            );
            let tree = parse_rust_tree_for_test(&source).unwrap();
            let context = RUST_STRUCTURAL_SPEC.call_site_context(tree.root_node(), &source);
            let attribute = nodes_of_kind(tree.root_node(), "attribute")
                .into_iter()
                .next()
                .unwrap();
            assert!(
                RUST_STRUCTURAL_SPEC.generator_construct_with_context(
                    attribute,
                    brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Decorator,
                    &source,
                    &context,
                ) == Some(expected),
                "{source}"
            );
        }
        for (source, expected) in [
            (
                "mod tests { use tokio::test; #[test] fn t() { let x = 1; } }",
                "rust_opaque_attribute",
            ),
            (
                "#[test] fn t() { let x = 1; }",
                "rust_body_preserving_attribute",
            ),
            (
                "#[cfg_attr(test, test)] fn t() { let x = 1; }",
                "rust_body_preserving_attribute",
            ),
        ] {
            let tree = parse_rust_tree_for_test(source).unwrap();
            let context = RUST_STRUCTURAL_SPEC.call_site_context(tree.root_node(), source);
            let attribute = nodes_of_kind(tree.root_node(), "attribute")
                .into_iter()
                .next()
                .unwrap();
            assert_eq!(
                RUST_STRUCTURAL_SPEC.generator_construct_with_context(
                    attribute,
                    brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Decorator,
                    source,
                    &context,
                ),
                Some(expected),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#10389: nested test attribute cannot reuse a source-file verdict by byte offset")]
    fn nested_test_attribute_checks_source_file_scope() {
        let source = "fn outer() { #[test] fn t() { let x = 1; } } use some_proc_macro::test;";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let context = RUST_STRUCTURAL_SPEC.call_site_context(tree.root_node(), source);
        let attribute = nodes_of_kind(tree.root_node(), "attribute")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.generator_construct_with_context(
                attribute,
                brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Decorator,
                source,
                &context,
            ),
            Some("rust_opaque_attribute")
        );
    }

    #[test]
    #[hardwon("#10389: let-else constant patterns are values while bare names bind")]
    fn refutable_let_else_uses_strict_pattern_selection() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const MAX: i32 = 1; fn f(v: Option<i32>) { let Some(MAX) = v else { return }; let _ = MAX; let Some(x) = v else { return }; let _ = x; }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        let context = RUST_STRUCTURAL_SPEC.call_site_context(root, source);
        for node in nodes_of_kind(root, "identifier") {
            if node.start_byte() < source.find("let Some(MAX)").unwrap() {
                continue;
            }
            match &source[node.byte_range()] {
                "MAX" if node.start_byte() == source.find("let Some(MAX)").unwrap() + 9 => {
                    assert_eq!(
                        context.binding_candidate_verdict_at(node.id()),
                        Some(BindingCandidateVerdict::ValueItem)
                    );
                }
                "x" if node.start_byte() == source.find("let Some(x)").unwrap() + 9 => {
                    assert_eq!(
                        context.binding_candidate_verdict_at(node.id()),
                        Some(BindingCandidateVerdict::Binding)
                    );
                }
                _ => {}
            }
        }
    }

    #[test]
    #[hardwon("#10389: test attribute scope prewalk scans a module once")]
    fn test_attribute_scope_preparation_is_linear_and_bounded() {
        let source = format!(
            "mod tests {{ use super::*; {} }}",
            (0..128)
                .map(|i| format!("#[test] fn t{i}() {{ let unused = {i}; }}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let tree = parse_rust_tree_for_test(&source).unwrap();
        let context = RUST_STRUCTURAL_SPEC.call_site_context(tree.root_node(), &source);
        assert!(
            context.test_attribute_scope_scans() <= 4,
            "{}",
            context.test_attribute_scope_scans()
        );

        let huge = format!(
            "{}#[test] fn t() {{ let unused = 1; }}",
            (0..40_000)
                .map(|i| format!("const C{i}: i32 = {i};"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let tree = parse_rust_tree_for_test(&huge).unwrap();
        let context = RUST_STRUCTURAL_SPEC
            .call_site_context_limited(tree.root_node(), &huge, 100_000, None)
            .unwrap();
        let attribute = nodes_of_kind(tree.root_node(), "attribute")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.generator_construct_with_context(
                attribute,
                brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Decorator,
                &huge,
                &context
            ),
            Some("rust_body_preserving_attribute")
        );
    }

    #[test]
    fn strict_bare_patterns_keep_value_items_and_named_struct_bindings_distinct() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const C: i32 = 1; struct S { field: i32 } fn f(v: i32) { match v { C => {}, S => {}, &C => {}, _ => {} } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        for (name, expected) in [
            ("C", BindingCandidateVerdict::ValueItem),
            ("S", BindingCandidateVerdict::Binding),
        ] {
            let pattern = nodes_of_kind(root, "identifier")
                .into_iter()
                .find(|node| {
                    &source[node.byte_range()] == name
                        && node
                            .parent()
                            .is_some_and(|parent| parent.kind() == "match_pattern")
                })
                .unwrap();
            assert_eq!(
                RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, pattern),
                expected,
                "{name}"
            );
            if name == "S" {
                let mut charge = |_: usize| Ok::<(), ()>(());
                assert_eq!(
                    crate::lexical_scope::rust_pattern_name_bounded(
                        root,
                        source,
                        pattern,
                        &mut charge,
                    ),
                    Ok(crate::lexical_scope::RustPatternName::Binding)
                );
            }
        }
        let reference_constant = nodes_of_kind(root, "identifier")
            .into_iter()
            .find(|node| {
                &source[node.byte_range()] == "C"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "reference_pattern")
            })
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, reference_constant),
            BindingCandidateVerdict::ValueItem
        );
        let mut charge = |_: usize| Ok::<(), ()>(());
        assert_eq!(
            crate::lexical_scope::rust_pattern_name_bounded(
                root,
                source,
                reference_constant,
                &mut charge,
            ),
            Ok(crate::lexical_scope::RustPatternName::ValueItem)
        );
    }

    #[test]
    fn inner_glob_keeps_outer_constant_pattern_open() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const C: i32 = 1; fn f(v: i32) { use dep::*; match v { C => {}, _ => {} } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let pattern = nodes_of_kind(root, "identifier")
            .into_iter()
            .find(|node| {
                &source[node.byte_range()] == "C"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "match_pattern")
            })
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, pattern),
            BindingCandidateVerdict::Open
        );
    }

    #[test]
    fn named_field_struct_does_not_hide_outer_value_item() {
        use brokk_bifrost_core::analyzer::structural::spec::BindingCandidateVerdict;
        let source = "const S: i32 = 1; fn f(v: i32) { struct S { field: i32 } match v { S => {}, _ => {} } }";
        let tree = parse_rust_tree_for_test(source).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let pattern = nodes_of_kind(root, "identifier")
            .into_iter()
            .find(|node| {
                &source[node.byte_range()] == "S"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "match_pattern")
            })
            .unwrap();
        assert_eq!(
            RUST_STRUCTURAL_SPEC.binding_candidate_verdict(root, source, pattern),
            BindingCandidateVerdict::ValueItem
        );
    }
}

#[cfg(test)]
mod parameter_tests {
    use super::*;
    use crate::test_helpers::{occurrence_text, parse_rust_fixture};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11397: qualified variant inside tuple-struct pattern is not a binder"
    )]
    fn qualified_variant_in_tuple_struct_pattern_is_not_a_binding() {
        let source = "enum E { V } fn f(x: Result<(), E>) { match x { Err(E::V) => {}, Err(e) => {}, _ => {} } }";
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let facts = &source_facts.structural;
        for (marker, offset, expected) in [
            ("E::V)", 3, OccurrenceRole::PatternPosition),
            ("Err(e)", 4, OccurrenceRole::Binder),
        ] {
            let start = source.find(marker).unwrap() + offset;
            let node = facts
                .nodes()
                .iter()
                .position(|node| {
                    let range = source_facts.occurrences.occurrence(node.occurrence).range;
                    range.start_byte == start && range.end_byte == start + 1
                })
                .unwrap() as u32;
            let roles = facts.occurrence_roles(node);
            assert!(roles.contains(&expected), "{marker}: {roles:?}");
            assert_eq!(
                roles.contains(&OccurrenceRole::Binder),
                expected == OccurrenceRole::Binder
            );
        }
    }

    #[test]
    fn golden_method_name_certificate_grammar_boundary() {
        let source = include_str!("../tests/fixtures/rust-method-name-certificate/source.rs");
        let parsed = parse_rust_fixture(source);
        let facts = parsed.source_facts.as_ref().unwrap();
        let mut rendered = String::new();
        for node in facts.structural.nodes() {
            if node.kind.satisfies(NormalizedKind::Call) {
                let text = occurrence_text(source, &facts.occurrences, node.occurrence);
                let certified = node
                    .call_site
                    .as_ref()
                    .is_some_and(|site| site.callee_name_fixed_by_method_syntax);
                rendered.push_str(&format!("{text}: {certified}\n"));
            }
        }
        assert_eq!(
            rendered,
            include_str!("../tests/fixtures/rust-method-name-certificate/expected.txt")
        );
    }

    #[test]
    fn parameters_are_named_structural_facts() {
        let source = "fn receive(password: &str) {}\n";
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().expect("Rust source facts");
        let parameter = source_facts
            .structural
            .nodes()
            .iter()
            .find(|node| node.kind == NormalizedKind::Parameter)
            .expect("parameter structural fact");

        assert_eq!(
            occurrence_text(source, &source_facts.occurrences, parameter.occurrence),
            "password: &str"
        );
        let name = parameter.name.expect("parameter name");
        assert_eq!(
            occurrence_text(source, &source_facts.occurrences, name),
            "password"
        );
    }

    #[test]
    fn constant_pattern_keeps_reference_occurrence_when_binding_is_excluded() {
        let source = "const C: i32 = 1; fn f(v: i32) { match v { C => {}, &C => {}, x if x > 0 => {}, _ => {} } }";
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let facts = &source_facts.structural;
        for marker in ["C =>", "&C =>"] {
            let start = source.find(marker).unwrap() + usize::from(marker.starts_with('&'));
            let node = facts
                .nodes()
                .iter()
                .position(|node| {
                    let range = source_facts.occurrences.occurrence(node.occurrence).range;
                    range.start_byte == start && range.end_byte == start + 1
                })
                .unwrap() as u32;
            let roles = facts.occurrence_roles(node);
            assert!(
                !roles.contains(&OccurrenceRole::Binder),
                "{marker}: {roles:?}"
            );
            assert!(
                roles.contains(&OccurrenceRole::PatternPosition),
                "{marker}: {roles:?}"
            );
        }
        let guard = source.find("if x >").unwrap() + 3;
        let node = facts
            .nodes()
            .iter()
            .position(|node| {
                let range = source_facts.occurrences.occurrence(node.occurrence).range;
                range.start_byte == guard && range.end_byte == guard + 1
            })
            .unwrap() as u32;
        assert!(
            facts
                .occurrence_roles(node)
                .contains(&OccurrenceRole::ValueReference)
        );
    }

    #[test]
    fn let_condition_constant_and_imported_match_pattern_keep_reference_possibility() {
        let source = "const C: i32 = 1; use dep::D; fn f(v: i32) { if let C = v {} match v { D => {}, _ => {} } }";
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let facts = &source_facts.structural;
        for (marker, expect_binder) in [("C = v", false), ("D =>", true)] {
            let start = source.find(marker).unwrap();
            let node = facts
                .nodes()
                .iter()
                .position(|node| {
                    let range = source_facts.occurrences.occurrence(node.occurrence).range;
                    range.start_byte == start && range.end_byte == start + 1
                })
                .unwrap() as u32;
            let roles = facts.occurrence_roles(node);
            assert_eq!(
                roles.contains(&OccurrenceRole::Binder),
                expect_binder,
                "{marker}: {roles:?}"
            );
            assert!(
                roles.contains(&OccurrenceRole::PatternPosition),
                "{marker}: {roles:?}"
            );
        }
    }
}

#[cfg(test)]
mod literal_tests {
    use super::*;
    use crate::test_helpers::{occurrence_text, parse_rust_fixture};

    #[test]
    fn byte_strings_are_string_literal_facts() {
        let source = "fn key() { let value = b\"0123456789abcdef\"; }\n";
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().expect("Rust source facts");
        let literal = source_facts
            .structural
            .nodes()
            .iter()
            .find(|node| node.kind == NormalizedKind::StringLiteral)
            .expect("byte-string structural fact");

        assert_eq!(
            occurrence_text(source, &source_facts.occurrences, literal.occurrence),
            "b\"0123456789abcdef\""
        );
    }

    #[test]
    fn byte_and_c_string_values_are_absent_from_string_facts() {
        let source = concat!(
            "fn key() {\n",
            "    let cooked = b\"ok\";\n",
            "    let raw = br\"x\";\n",
            "    let c_cooked = c\"main\";\n",
            "    let c_raw = cr\"y\";\n",
            "    let text = \"ok\";\n",
            "}\n",
        );
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().expect("Rust source facts");
        let value_for = |spelling: &str| {
            source_facts
                .structural
                .nodes()
                .iter()
                .find(|node| {
                    node.kind == NormalizedKind::StringLiteral
                        && occurrence_text(source, &source_facts.occurrences, node.occurrence)
                            == spelling
                })
                .map(|node| node.string_value.clone())
                .unwrap_or_else(|| panic!("missing string-literal fact for {spelling}"))
        };

        assert_eq!(value_for("b\"ok\""), None);
        assert_eq!(value_for("br\"x\""), None);
        assert_eq!(value_for("c\"main\""), None);
        assert_eq!(value_for("cr\"y\""), None);
        assert_eq!(value_for("\"ok\""), Some("ok".to_owned()));
    }

    #[test]
    fn invalid_string_literals_keep_structural_facts_without_values() {
        let source = r#"
fn literals() {
    let emoji = "\💩";
    let symbol = "\●";
    let character = 'a';
    let raw = r"\💩";
    let valid = "\u{1F4A9}";
    let invalid_char = '\💩';
    let unicode = "\u{_0000}";
}
"#;
        let parsed = parse_rust_fixture(source);
        let source_facts = parsed.source_facts.as_ref().expect("Rust source facts");
        let value_for = |spelling: &str| {
            source_facts
                .structural
                .nodes()
                .iter()
                .find(|node| {
                    node.kind == NormalizedKind::StringLiteral
                        && occurrence_text(source, &source_facts.occurrences, node.occurrence)
                            == spelling
                })
                .map(|node| node.string_value.clone())
                .unwrap_or_else(|| panic!("missing string-literal fact for {spelling}"))
        };

        assert_eq!(value_for(r#""\💩""#), None);
        assert_eq!(value_for(r#""\●""#), None);
        assert_eq!(value_for("'a'"), None);
        assert_eq!(value_for(r#"r"\💩""#), Some("\\💩".to_owned()));
        assert_eq!(value_for(r#""\u{1F4A9}""#), Some("💩".to_owned()));
    }
}

#[cfg(test)]
mod type_argument_role_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
    use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;

    #[test]
    fn calls_publish_generic_function_and_scoped_path_type_arguments() {
        let source = concat!(
            "struct Wrapper<T>(core::marker::PhantomData<T>);\n",
            "impl<T> Wrapper<T> { fn new() -> Self { loop {} } }\n",
            "fn make<T>() {}\n",
            "fn use_values() {\n",
            "    make::<u8>();\n",
            "    Wrapper::<des::Des>::new();\n",
            "}\n",
        );
        let tree = parse_rust_tree_for_test(source).expect("Rust tree");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                calls.push(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        calls.sort_unstable_by_key(|node| node.start_byte());
        assert_eq!(calls.len(), 2);

        let mut argument_texts = Vec::new();
        for call in calls {
            let mut facts = PrimarySourceFactCollector::new(source);
            let parents = ParentIndex::new(tree.root_node());
            let mut sink = RoleSink::new(source, &mut facts, 32, None, &parents);
            RUST_STRUCTURAL_SPEC.extract(call, NormalizedKind::Call, &mut sink);
            let (_, _, roles, _, _, stop) = sink.into_parts();
            assert_eq!(stop, None);
            let texts = roles
                .iter()
                .filter(|role| role.role == Role::TypeArguments)
                .map(|role| {
                    let range = facts.occurrence(role.occurrence).range;
                    source[range.start_byte..range.end_byte].to_owned()
                })
                .collect::<Vec<_>>();
            argument_texts.push(texts);
        }

        assert_eq!(argument_texts, vec![vec!["u8"], vec!["des::Des"]]);
    }
}

#[cfg(test)]
mod result_use_tests {
    use super::{RustCallResultUseIndex, rust_call_result_use, rust_method_call_parts};
    use crate::structural::RUST_STRUCTURAL_SPEC;
    use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
    use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
    use brokk_bifrost_core::analyzer::structural::result_use::{
        CallResultUse, IntentionalDiscardKind,
    };
    use brokk_bifrost_core::analyzer::structural::spec::{RoleSink, StructuralSpec};
    use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
    use tree_sitter::Parser;

    fn tree(source: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("Rust grammar");
        parser.parse(source, None).expect("Rust tree")
    }

    fn call_nodes(tree: &tree_sitter::Tree) -> Vec<tree_sitter::Node<'_>> {
        let mut calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                calls.push(node);
            }
            for index in (0..node.named_child_count()).rev() {
                stack.push(node.named_child(index).expect("named child"));
            }
        }
        calls.sort_by_key(|node| node.start_byte());
        calls
    }

    #[test]
    fn statement_and_explicit_drop_forms_are_distinct_from_consumed_contexts() {
        let source = concat!(
            "fn sink(_: i32) {}\n",
            "fn f() -> i32 { 1 }\n",
            "fn run() -> i32 {\n",
            "    f();\n",
            "    let _ = f();\n",
            "    drop(f());\n",
            "    sink(f());\n",
            "    return f();\n",
            "}\n",
        );
        let tree = tree(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let calls = call_nodes(&tree);
        assert_eq!(calls.len(), 7, "{}", tree.root_node().to_sexp());
        assert_eq!(
            rust_call_result_use(calls[0], source).for_port(0),
            CallResultUse::Discarded
        );
        assert!(matches!(
            rust_call_result_use(calls[1], source).for_port(0),
            CallResultUse::IntentionalDiscard(IntentionalDiscardKind::RustLetUnderscore)
        ));
        assert!(matches!(
            rust_call_result_use(calls[2], source).for_port(0),
            CallResultUse::Discarded
        ));
        assert_eq!(
            rust_call_result_use(calls[3], source).for_port(0),
            CallResultUse::IntentionalDiscard(IntentionalDiscardKind::RustDrop)
        );
        assert_eq!(
            rust_call_result_use(calls[4], source).for_port(0),
            CallResultUse::Discarded
        );
        assert_eq!(
            rust_call_result_use(calls[5], source).for_port(0),
            CallResultUse::Consumed
        );
        assert_eq!(
            rust_call_result_use(calls[6], source).for_port(0),
            CallResultUse::Consumed
        );
    }

    #[test]
    fn closure_tail_and_recovered_syntax_stay_open() {
        let closure_source = "fn f() -> i32 { 1 }\nfn run() { let _closure = || f(); }\n";
        let closure_tree = tree(closure_source);
        assert!(!closure_tree.root_node().has_error());
        let calls = call_nodes(&closure_tree);
        assert_eq!(
            rust_call_result_use(calls[0], closure_source).for_port(0),
            CallResultUse::Open(
                brokk_bifrost_core::analyzer::structural::result_use::CallResultUseOpenReason::DeferredContext
            )
        );
        let recovered_source = "fn f() -> i32 { 1 }\nfn run() { let _ = f(, 1); }\n";
        let recovered_tree = tree(recovered_source);
        assert!(recovered_tree.root_node().has_error());
        let recovered_calls = call_nodes(&recovered_tree);
        assert!(matches!(
            rust_call_result_use(recovered_calls[0], recovered_source).for_port(0),
            CallResultUse::Open(_)
        ));
    }

    #[test]
    fn recovery_boundary_keeps_calls_open_and_hides_declarations() {
        use brokk_bifrost_core::analyzer::structural::result_use::CallResultUseOpenReason;
        let source = "match { fn nested() {} f(); }; fn sibling() {}";
        let tree = tree(source);
        let calls = call_nodes(&tree);
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].has_error(), "call itself must be clean");
        let mut parent = calls[0].parent();
        let mut recovered = false;
        while let Some(node) = parent {
            recovered |= node.is_error() || node.is_missing();
            parent = node.parent();
        }
        assert!(recovered, "{}", tree.root_node().to_sexp());
        assert_eq!(
            rust_call_result_use(calls[0], source).for_port(0),
            CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
        );
        let recovered_block = calls[0].parent().unwrap().parent().unwrap();
        assert_eq!(recovered_block.kind(), "block");
        let nested = recovered_block.named_child(0).unwrap();
        assert_eq!(nested.kind(), "function_item");
        assert_eq!(
            nested
                .child_by_field_name("name")
                .unwrap()
                .utf8_text(source.as_bytes())
                .unwrap(),
            "nested"
        );
        let parsed = crate::test_helpers::parse_rust_fixture(source);
        let mut declarations = parsed
            .declarations()
            .iter()
            .map(|unit| unit.identifier())
            .collect::<Vec<_>>();
        declarations.sort_unstable();
        assert_eq!(
            declarations,
            ["sibling"],
            "ERROR interior must not publish declarations: {}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn exact_index_uses_the_call_span() {
        let source = "fn f() -> i32 { 1 }\nfn run() { f(); }\n";
        let tree = tree(source);
        let calls = call_nodes(&tree);
        let index = RustCallResultUseIndex::new(tree.root_node(), source);
        assert_eq!(
            index
                .at_span(calls[0].start_byte(), calls[0].end_byte())
                .expect("indexed call")
                .for_port(0),
            CallResultUse::Discarded
        );
        assert!(index.at_span(source.len(), source.len()).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5522: numeric tuple fields and parenthesized callable fields are not Rust method calls"
    )]
    fn rust_method_call_shape_requires_an_unparenthesized_named_field() {
        let source = concat!(
            "type Callable = fn(i32);\n",
            "struct TupleHolder(Callable, (Callable, Callable));\n",
            "struct Holder { callback: Callable, method: Callable }\n",
            "impl Holder {\n",
            "    fn callback(&self, _: i32) {}\n",
            "    fn method<T>(&self, _: T) {}\n",
            "}\n",
            "impl TupleHolder {\n",
            "    fn run(&self, holder: &Holder) {\n",
            "    self.0(1);\n",
            "    self.1.0(2);\n",
            "    (self.0)(3);\n",
            "    holder.callback(4);\n",
            "    (holder.callback)(5);\n",
            "    holder.method::<i32>(6);\n",
            "    }\n",
            "}\n",
        );
        let tree = tree(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let calls = call_nodes(&tree);
        let shapes = calls
            .iter()
            .copied()
            .map(|call| {
                let function = call.child_by_field_name("function").expect("call function");
                let call_text = &source[call.start_byte()..call.end_byte()];
                let shape = rust_method_call_parts(function).map(|(receiver, member)| {
                    (
                        source[receiver.start_byte()..receiver.end_byte()].to_owned(),
                        source[member.start_byte()..member.end_byte()].to_owned(),
                    )
                });
                (call_text, shape)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            shapes,
            vec![
                ("self.0(1)", None),
                ("self.1.0(2)", None),
                ("(self.0)(3)", None),
                (
                    "holder.callback(4)",
                    Some(("holder".to_owned(), "callback".to_owned()))
                ),
                ("(holder.callback)(5)", None),
                (
                    "holder.method::<i32>(6)",
                    Some(("holder".to_owned(), "method".to_owned()))
                ),
            ]
        );
        for (call, expected_receiver) in
            calls
                .iter()
                .copied()
                .zip([None, None, None, Some("holder"), None, Some("holder")])
        {
            let parents = ParentIndex::new(tree.root_node());
            let mut facts = PrimarySourceFactCollector::new(source);
            let mut sink = RoleSink::new(source, &mut facts, 16, None, &parents);
            RUST_STRUCTURAL_SPEC.extract(call, NormalizedKind::Call, &mut sink);
            let (_, _, roles, _, _, stop) = sink.into_parts();
            assert_eq!(stop, None);
            let receivers = roles
                .iter()
                .filter(|role| role.role == Role::Receiver)
                .map(|role| {
                    let range = facts.occurrence(role.occurrence).range;
                    &source[range.start_byte..range.end_byte]
                })
                .collect::<Vec<_>>();
            assert_eq!(receivers, expected_receiver.into_iter().collect::<Vec<_>>());
        }
    }
}

#[test]
fn callee_provenance_walk_obeys_the_extraction_work_allowance() {
    // The alias form also charges the write scans of both mutable bindings.
    for source in [
        "fn run<F: Fn()>(f: F) { f(); }",
        "fn run<F: FnMut()>(mut f: F) { let mut g = f; g(); }",
    ] {
        let tree = parse_rust_tree_for_test(source).expect("Rust grammar");
        let mut stack = vec![tree.root_node()];
        let call = loop {
            let node = stack.pop().expect("fixture call");
            if node.kind() == "call_expression" {
                break node;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        };
        let mut work = 0;
        let fact = rust_callee_provenance(call, source, &mut |amount| {
            work += amount;
            Ok::<_, ()>(())
        })
        .expect("unlimited classification");
        assert_eq!(
            fact.provenance,
            CalleeProvenance::CallerSupplied,
            "{source}"
        );
        assert!(work > 1);
        let mut remaining = work - 1;
        assert!(
            rust_callee_provenance(call, source, &mut |amount| {
                remaining = remaining.checked_sub(amount).ok_or(())?;
                Ok::<_, ()>(())
            })
            .is_err(),
            "{source}"
        );
    }
}

#[cfg(test)]
mod attribute_role_grammar_tests {
    use super::parse_rust_tree_for_test;
    #[test]
    fn grammar_derive_and_ordinary_attribute_arguments() {
        for (attribute, expected) in [("derive", true), ("allow", false), ("custom", false)] {
            let source = format!("#[{attribute}(Marker)] struct Item;");
            let tree = parse_rust_tree_for_test(&source).unwrap();
            assert!(!tree.root_node().has_error());
            let mut pending = vec![tree.root_node()];
            let marker = loop {
                let node = pending.pop().expect("Marker token");
                if node.kind() == "identifier" && node.utf8_text(source.as_bytes()) == Ok("Marker")
                {
                    break node;
                }
                pending.extend(node.named_children(&mut node.walk()));
            };
            assert_eq!(marker.parent().unwrap().kind(), "token_tree");
            assert_eq!(
                super::is_inside_derive_attribute(marker, &source),
                expected,
                "{attribute}"
            );
        }
    }
}

#[cfg(test)]
mod ownership_role_grammar_boundary {
    use super::*;

    #[test]
    fn ownership_structural_roles_follow_grammar_fields() {
        let source = "use dep::*; use root::{a, nest::{b as c, *}}; fn f() { module::helper(); Wrapper::<Outer>::make::<Inner>(); let S { member: bound } = value; }";
        let tree = crate::test_helpers::parse_rust(source);
        assert!(!tree.root_node().has_error());
        let parents = ParentIndex::new(tree.root_node());
        let mut nodes = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            nodes.push(node);
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        nodes.sort_by_key(Node::start_byte);
        // Grammar-selected import targets and struct-pattern fields carry
        // different namespaces despite sharing identifier-like spellings.
        for (text, kind, parent_kind, field, role) in [
            (
                "dep",
                "identifier",
                "use_wildcard",
                None,
                OccurrenceRole::ImportTarget,
            ),
            (
                "member",
                "field_identifier",
                "field_pattern",
                Some("name"),
                OccurrenceRole::MemberPosition,
            ),
            (
                "bound",
                "identifier",
                "field_pattern",
                Some("pattern"),
                OccurrenceRole::Binder,
            ),
        ] {
            let node = nodes
                .iter()
                .copied()
                .find(|node| node.kind() == kind && &source[node.byte_range()] == text)
                .unwrap();
            let parent = node.parent().unwrap();
            assert_eq!(parent.kind(), parent_kind);
            assert_eq!(field_name_in_parent(parent, node), field);
            assert_eq!(rust_occurrence_role(node), Some(role));
        }
        let mut output = Vec::new();
        for node in nodes
            .iter()
            .copied()
            .filter(|node| matches!(node.kind(), "call_expression" | "use_declaration"))
        {
            let mut facts = PrimarySourceFactCollector::new(source);
            let mut sink = RoleSink::new(source, &mut facts, 32, None, &parents);
            let kind = if node.kind() == "call_expression" {
                NormalizedKind::Call
            } else {
                NormalizedKind::Import
            };
            RUST_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
            let (_, _, roles, _, _, stop) = sink.into_parts();
            assert_eq!(stop, None);
            let mut selected = roles
                .into_iter()
                .filter(|role| {
                    matches!(
                        role.role,
                        Role::Module | Role::Receiver | Role::TypeArguments
                    )
                })
                .map(|role| {
                    let range = facts.occurrence(role.occurrence).range;
                    (
                        role.role,
                        source[range.start_byte..range.end_byte].to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            selected.sort_unstable();
            output.push(selected);
        }
        assert_eq!(
            output,
            [
                vec![(Role::Module, "dep".into())],
                vec![(Role::Module, "a".into()), (Role::Module, "c".into())],
                vec![(Role::Receiver, "module".into())],
                vec![
                    (Role::Receiver, "Wrapper::<Outer>".into()),
                    (Role::TypeArguments, "Inner".into()),
                    (Role::TypeArguments, "Outer".into())
                ],
            ]
        );
    }
}

#[cfg(test)]
fn parse_rust_tree_for_test(source: &str) -> Option<tree_sitter::Tree> {
    // Standalone fixtures have no analyzer owner; retain nothing across calls.
    let caches = crate::lexical_scope::RustLexicalCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    crate::lexical_scope::parse_rust_tree_with(&caches, source)
}

#[cfg(test)]
mod callee_role_grammar_boundary {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#11988: function-name tokens seeded duplicate sensitive-variable sources")]
    fn callee_paths_arguments_and_method_names() {
        let source = "fn example() { a::b(arg); T::new(); let f = || {}; f(); obj.foo(arg); direct::<Ty>(arg); Wrapper::<Outer>::make::<Inner>(); (wrapped)(); (modu::nested)(); }";
        let tree = crate::test_helpers::parse_rust(source);
        assert!(!tree.root_node().has_error());
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            let text = node.utf8_text(source.as_bytes()).unwrap();
            let expected = match text {
                "b" | "new" | "direct" | "make" | "wrapped" | "nested" => {
                    Some(OccurrenceRole::CalleePosition)
                }
                "f" if node.parent().unwrap().kind() == "call_expression" => {
                    Some(OccurrenceRole::CalleePosition)
                }
                "a" | "T" | "modu" => Some(OccurrenceRole::PathSegment),
                "Wrapper" => Some(OccurrenceRole::TypeOperand),
                "arg" => Some(OccurrenceRole::ValueReference),
                "obj" => Some(OccurrenceRole::ReceiverPosition),
                "foo" => Some(OccurrenceRole::MemberPosition),
                "Ty" | "Outer" | "Inner" => Some(OccurrenceRole::TypeOperand),
                _ => None,
            };
            if let Some(expected) = expected {
                assert_eq!(rust_occurrence_role(node), Some(expected), "{text}");
                if text == "a" {
                    use brokk_bifrost_core::analyzer::structural::occurrences::{
                        Namespace, default_occurrence_namespace,
                    };
                    assert_eq!(
                        default_occurrence_namespace(expected, None),
                        Some(Namespace::PathPrefix)
                    );
                }
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
    }
}

#[cfg(test)]
mod kind_role_table_invariants {
    use super::*;

    #[test]
    fn declared_pairs_are_reachable_valid_and_well_typed() {
        for spec in [&RUST_STRUCTURAL_SPEC as &dyn StructuralSpec] {
            let table = spec.kind_role_capabilities().expect("adapter opted in");
            for &(kind, role, support) in table.entries() {
                assert!(spec.emits_kind(kind), "{:?} {:?}", kind, role);
                assert!(role.valid_for(kind), "{:?} {:?}", kind, role);
                assert!(support.valid_for_role(role), "{:?} {:?}", kind, role);
            }
        }
    }
}
