use super::nfa::{NfaBuildStop, NfaBuilder, NfaState};
use super::*;

#[test]
fn admitted_nfa_compilation_preserves_language_and_unwinds() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let facts = qs6_parse("a");
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=4096 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            match RegexNfa::compile_admitted(&facts, 0, None, &mut frame) {
                Err(_) => failures += 1,
                Ok(Ok(nfa)) => {
                    successes += 1;
                    assert!(nfa.match_prefix_capture_groups("a").0);
                    assert!(!nfa.match_prefix_capture_groups("b").0);
                    drop(nfa);
                }
                Ok(Err(error)) => panic!("unexpected NFA refusal: {error:?}"),
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
    for pattern in ["a{2,3}", "(a|b)+", "a*+"] {
        let facts = qs6_parse(pattern);
        let expected = RegexNfa::compile(&facts, 0, None).unwrap();
        let mut completed = 0;
        for limit in [0, 128, 512, 2048, 8192, 65536, 1024 * 1024] {
            let mut owner = Owner { live: 0, limit };
            {
                let mut frame = AdmissionFrame::new(&mut owner);
                match RegexNfa::compile_admitted(&facts, 0, None, &mut frame) {
                    Err(_) => {}
                    Ok(Ok(nfa)) => {
                        completed += 1;
                        for sample in ["", "a", "aa", "ab", "bbb"] {
                            assert_eq!(
                                nfa.match_prefix_capture_groups(sample),
                                expected.match_prefix_capture_groups(sample),
                                "pattern={pattern}, sample={sample}"
                            );
                        }
                    }
                    Ok(Err(error)) => panic!("unexpected NFA refusal for {pattern}: {error:?}"),
                }
            }
            assert_eq!(owner.live, 0, "pattern={pattern}, limit={limit}");
        }
        assert!(completed > 0, "pattern={pattern}");
    }
}

#[test]
fn admitted_positive_closure_releases_consumed_nfa_on_refusal() {
    use crate::analyzer::structural::admission::StructuralAdmission;
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let facts = qs6_parse("a");
    let mut owner = Owner {
        live: 0,
        limit: usize::MAX,
    };
    let nfa = RegexNfa::compile_admitted(&facts, 0, None, &mut owner)
        .unwrap()
        .unwrap();
    owner.limit = owner.live;
    assert!(nfa.positive_closure_admitted(&mut owner).is_err());
    assert_eq!(owner.live, 0);
}

#[test]
fn admitted_character_set_union_refuses_before_mutation() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission, try_push};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let other = CharacterSet {
        ranges: vec![(2, 4), (8, 9), (12, 12), (20, 21)],
    };
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=1024 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let mut set = CharacterSet { ranges: Vec::new() };
            if try_push(&mut set.ranges, (1, 1), &mut frame).is_ok() {
                match set.union_with_admission(&other, &mut frame) {
                    Ok(()) => {
                        successes += 1;
                        assert_eq!(set.ranges, [(1, 4), (8, 9), (12, 12), (20, 21)]);
                    }
                    Err(_) => {
                        failures += 1;
                        assert_eq!(set.ranges, [(1, 1)]);
                    }
                }
            } else {
                failures += 1;
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

#[test]
fn admitted_character_set_difference_releases_intermediates() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let left = CharacterSet {
        ranges: vec![(1, 10), (20, 25)],
    };
    let right = CharacterSet {
        ranges: vec![(4, 6), (9, 21)],
    };
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=2048 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            match left.difference_with_admission(&right, &mut frame) {
                Err(_) => failures += 1,
                Ok(result) => {
                    successes += 1;
                    assert_eq!(result.ranges, [(1, 3), (7, 8), (22, 25)]);
                    drop(result);
                }
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

#[test]
fn admitted_character_set_case_folding_releases_on_refusal() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=512 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            match CharacterSet::one_with_admission('a', &mut frame) {
                Err(_) => failures += 1,
                Ok(mut set) => match set.add_ascii_case_variants_with_admission(&mut frame) {
                    Err(_) => failures += 1,
                    Ok(()) => {
                        successes += 1;
                        assert!(set.contains('a') && set.contains('A'));
                        assert!(!set.contains('b'));
                        let copy = set.clone_with_admission(&mut frame);
                        if let Ok(copy) = copy {
                            assert_eq!(copy, set);
                        }
                    }
                },
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

#[test]
fn admitted_nfa_closures_preserve_order_and_unwind() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let nfa = RegexNfa {
        states: vec![
            NfaState {
                epsilon: vec![1, 2],
                ..NfaState::default()
            },
            NfaState {
                epsilon: vec![2],
                ..NfaState::default()
            },
            NfaState::default(),
        ],
        start: 0,
        end: 2,
    };
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=2048 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            match nfa.epsilon_closures_admitted(&mut frame) {
                Ok(closures) => {
                    successes += 1;
                    assert_eq!(closures, [vec![0, 2, 1], vec![1, 2], vec![2]]);
                    drop(closures);
                }
                Err(_) => failures += 1,
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

#[test]
fn admitted_nfa_product_refuses_without_leaking() {
    use crate::analyzer::structural::admission::StructuralAdmission;
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let nfa = RegexNfa::compile(&qs6_parse("a"), 0, None).unwrap();
    let mut failed = 0;
    let mut succeeded = 0;
    let mut other_failures = 0;
    let mut other_successes = 0;
    for limit in 0..=2048 {
        let mut owner = Owner { live: 0, limit };
        match nfa.intersects_on_nonempty_string_admitted(&nfa, &mut 65536, &mut owner) {
            Err(_) => failed += 1,
            Ok(Ok(true)) => succeeded += 1,
            other => panic!("unexpected product result: {other:?}"),
        }
        assert_eq!(owner.live, 0, "limit={limit}");
        match nfa.has_repartitioned_prefix_admitted(&nfa, &nfa, &mut 65536, &mut owner) {
            Err(_) => other_failures += 1,
            Ok(Ok(result)) => {
                other_successes += 1;
                assert_eq!(
                    result,
                    nfa.has_repartitioned_prefix(&nfa, &nfa, &mut 65536)
                        .unwrap()
                );
            }
            other => panic!("unexpected repartition result: {other:?}"),
        }
        assert_eq!(owner.live, 0, "limit={limit}");
        match nfa.has_pumpable_fork_admitted(&mut 65536, &mut owner) {
            Err(_) => other_failures += 1,
            Ok(Ok(result)) => {
                other_successes += 1;
                assert_eq!(result, nfa.has_pumpable_fork(&mut 65536).unwrap());
            }
            other => panic!("unexpected fork result: {other:?}"),
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failed > 0 && succeeded > 0);
    assert!(other_failures > 0 && other_successes > 0);
}

#[test]
fn admitted_nfa_match_transfers_capture_set_and_unwinds() {
    use crate::analyzer::structural::admission::StructuralAdmission;
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let nfa = RegexNfa::compile(&qs6_parse("(a)"), 0, None).unwrap();
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=4096 {
        let mut owner = Owner { live: 0, limit };
        match nfa.match_prefix_capture_groups_admitted("a", &mut owner) {
            Err(_) => failures += 1,
            Ok((matched, groups)) => {
                successes += 1;
                assert!(matched);
                assert_eq!(groups, HashSet::from([1]));
                let bytes = crate::allocation_size::hash_table_heap_bytes(
                    groups.capacity(),
                    std::mem::size_of::<usize>(),
                );
                drop(groups);
                owner.release(bytes);
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

#[test]
fn admitted_mapping_preserves_order_and_releases_on_refusal() {
    use crate::analyzer::Range;
    use crate::analyzer::structural::admission::{StructuralAdmission, vec_bytes};
    use crate::analyzer::structural::spec::EmbeddedLeafSink;
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let source = "\r\na|b";
    let chars = (2..5)
        .map(|i| MappedChar {
            source_start: i,
            source_end: i + 1,
        })
        .collect::<Vec<_>>();
    let range = Range {
        start_byte: 2,
        end_byte: 5,
        start_line: 2,
        end_line: 2,
    };
    let facts = qs6_parse("a|b");
    let expected = facts_to_embedded(facts.clone(), &chars, range, source);
    let construct_bytes = facts
        .iter()
        .filter_map(|f| f.construct.as_ref())
        .map(|s| vec_bytes::<u8>(s.capacity()).unwrap())
        .sum();
    let mut failures = 0;
    let mut successes = 0;
    for limit in construct_bytes..=4096 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut sink = EmbeddedLeafSink::new(Some(&mut owner));
            let succeeded = {
                let mut scratch = sink.temporary(construct_bytes).unwrap();
                let result = facts_to_embedded_admitted(
                    facts.clone(),
                    &chars,
                    range,
                    source,
                    0,
                    &mut scratch,
                );
                result.is_ok()
            };
            if succeeded {
                successes += 1;
                let (actual, bytes) = sink.finish_with_charges();
                assert_eq!(actual, expected);
                let vector_bytes =
                    vec_bytes::<crate::analyzer::structural::spec::EmbeddedLeafFact>(
                        actual.capacity(),
                    )
                    .unwrap();
                drop(actual);
                owner.release(vector_bytes + bytes);
            } else {
                failures += 1;
            }
        }
        assert_eq!(owner.live, 0);
    }
    assert!(failures > 0 && successes > 0);
}

struct LiteralSyntax;

#[test]
fn admitted_parser_matches_legacy_output_and_releases_on_refusal() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    for pattern in ["a", "(a|aa)*b", "a+a+$", "[a-c]", "example.com", "(abc"] {
        let expected = format!("{:?}", qs6_parse(pattern));
        let mut failed = 0;
        let mut succeeded = 0;
        for limit in [0, 128, 512, 2048, 8192, 65536, 1024 * 1024] {
            let mut owner = Owner { live: 0, limit };
            {
                let mut frame = AdmissionFrame::new(&mut owner);
                match RegexParser::parse_value_admitted(
                    pattern,
                    flags,
                    false,
                    &LiteralSyntax,
                    &mut frame,
                ) {
                    Err(_) => failed += 1,
                    Ok(facts) => {
                        succeeded += 1;
                        assert_eq!(format!("{facts:?}"), expected, "pattern={pattern}");
                    }
                }
            }
            assert_eq!(owner.live, 0, "pattern={pattern}, limit={limit}");
        }
        assert!(failed > 0 && succeeded > 0, "pattern={pattern}");
    }
}

#[test]
fn admitted_redos_classifier_refuses_without_leaking() {
    use super::parser::ParserContext;
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    let facts = qs6_parse("(a|aa)*b");
    assert!(
        facts
            .iter()
            .any(|fact| fact.kind == NormalizedKind::RegexRiskExponential)
    );
    let mut failed = 0;
    let mut succeeded = 0;
    for limit in [0, 1024, 8192, 65536, 1024 * 1024] {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let mut parser = RegexParser::new("(a|aa)*b", flags, false, &LiteralSyntax);
            parser.facts = facts.clone();
            let mut context = ParserContext {
                admission: &mut frame,
                admitted_hooks: true,
            };
            match parser.classify_redos(&mut context) {
                Err(_) => failed += 1,
                Ok(()) => {
                    succeeded += 1;
                    assert!(
                        parser
                            .pending_risks
                            .iter()
                            .any(|risk| risk.0 == NormalizedKind::RegexRiskExponential)
                    );
                }
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failed > 0 && succeeded > 0);
}

#[test]
fn admitted_polynomial_classifier_refuses_without_leaking() {
    use super::parser::ParserContext;
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    let facts = qs6_parse("a+a+$");
    assert!(
        facts
            .iter()
            .any(|fact| fact.kind == NormalizedKind::RegexRiskPolynomial)
    );
    let mut failed = 0;
    let mut succeeded = 0;
    for limit in [0, 128, 512, 2048, 65536] {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let mut parser = RegexParser::new("a+a+$", flags, false, &LiteralSyntax);
            parser.facts = facts.clone();
            let mut context = ParserContext {
                admission: &mut frame,
                admitted_hooks: true,
            };
            match parser.classify_polynomial_redos(&mut context) {
                Err(_) => failed += 1,
                Ok(()) => {
                    succeeded += 1;
                    assert!(
                        parser
                            .pending_risks
                            .iter()
                            .any(|risk| risk.0 == NormalizedKind::RegexRiskPolynomial)
                    );
                }
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failed > 0 && succeeded > 0);
}

#[test]
fn admitted_hostname_classifier_refuses_without_leaking() {
    use super::parser::ParserContext;
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    let facts = qs6_parse("example.com");
    assert!(
        facts
            .iter()
            .any(|fact| fact.kind == NormalizedKind::RegexRiskHostname)
    );
    let mut failed = 0;
    let mut succeeded = 0;
    for limit in [0, 1024, 4096, 65536, 1024 * 1024] {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let mut parser = RegexParser::new("example.com", flags, false, &LiteralSyntax);
            parser.facts = facts.clone();
            let mut context = ParserContext {
                admission: &mut frame,
                admitted_hooks: true,
            };
            match parser.classify_hostname(&mut context) {
                Err(_) => failed += 1,
                Ok(()) => {
                    succeeded += 1;
                    assert!(
                        parser
                            .pending_risks
                            .iter()
                            .any(|risk| risk.0 == NormalizedKind::RegexRiskHostname)
                    );
                }
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failed > 0 && succeeded > 0);
}

#[test]
fn parser_fact_and_diagnostic_admission_unwinds() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    let mut failures = 0;
    let mut successes = 0;
    for limit in 0..=1024 {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let mut parser = RegexParser::new("", flags, false, &LiteralSyntax);
            let result = parser
                .add_fact_admitted(
                    NormalizedKind::RegexPattern,
                    (0, 0),
                    None,
                    None,
                    None,
                    &mut frame,
                )
                .and_then(|_| parser.mark_incomplete_admitted(0, 0, "incomplete", &mut frame));
            if result.is_err() {
                failures += 1;
            } else {
                successes += 1;
                assert_eq!(parser.facts.len(), 1);
                assert_eq!(parser.incomplete.as_ref().unwrap().2, "incomplete");
            }
        }
        assert_eq!(owner.live, 0, "limit={limit}");
    }
    assert!(failures > 0 && successes > 0);
}

impl RegexSyntax for LiteralSyntax {
    fn group_prefix(&self, chars: &[char], start: usize) -> GroupPrefix {
        if chars.get(start + 1) == Some(&':') {
            GroupPrefix::Noncapturing
        } else {
            GroupPrefix::Unsupported
        }
    }
    fn group_prefix_admitted(
        &self,
        chars: &[char],
        start: usize,
        _: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<GroupPrefix, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(self.group_prefix(chars, start))
    }
    fn incomplete_group_end(&self, _: &[char], _: usize) -> Option<usize> {
        None
    }
    fn inline_flags(&self, _: &[char], _: usize, _: RegexFlags) -> Option<(usize, RegexFlags)> {
        None
    }
    fn escape(
        &self,
        _: &[char],
        _: usize,
        _: bool,
        _: RegexFlags,
        _: &CaptureGroups,
    ) -> Option<EscapeValue> {
        None
    }
    fn escape_admitted(
        &self,
        _: &[char],
        _: usize,
        _: bool,
        _: RegexFlags,
        _: &CaptureGroups,
        _: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<EscapeValue>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(None)
    }
    fn class_atom(&self, chars: &[char], start: usize, _: RegexFlags) -> Option<ClassAtom> {
        let value = *chars.get(start)?;
        assert_ne!(value, '\\', "literal-only test syntax");
        Some(ClassAtom {
            start,
            end: start + 1,
            value: Some(value),
            set: Some(CharacterSet::one(value)),
            kind: NormalizedKind::RegexLiteral,
            construct: Some(value.to_string()),
            backspace: false,
            incomplete: None,
        })
    }
    fn class_atom_admitted(
        &self,
        chars: &[char],
        start: usize,
        _: RegexFlags,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<ClassAtom>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, try_box_str};
        let Some(&value) = chars.get(start) else {
            return Ok(None);
        };
        assert_ne!(value, '\\', "literal-only test syntax");
        let mut frame = AdmissionFrame::new(admission);
        let set = CharacterSet::one_with_admission(value, &mut frame)?;
        let construct = try_box_str(value.encode_utf8(&mut [0; 4]), &mut frame)?.into_string();
        let atom = ClassAtom {
            start,
            end: start + 1,
            value: Some(value),
            set: Some(set),
            kind: NormalizedKind::RegexLiteral,
            construct: Some(construct),
            backspace: false,
            incomplete: None,
        };
        frame.finish();
        Ok(Some(atom))
    }
    fn wildcard(&self, _: RegexFlags) -> CharacterSet {
        CharacterSet::any_except_newline()
    }
    fn wildcard_admitted(
        &self,
        _: RegexFlags,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, crate::execution_memory_budget::MemoryBudgetExceeded> {
        CharacterSet::any_except_newline_with_admission(admission)
    }
    fn fold_case(&self, set: CharacterSet, _: RegexFlags) -> CharacterSet {
        set
    }
    fn fold_case_admitted(
        &self,
        set: CharacterSet,
        _: RegexFlags,
        _: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(set)
    }
    fn case_folding_is_complete(&self, _: RegexFlags) -> bool {
        true
    }
    fn verbose_whitespace(&self, _: char) -> bool {
        false
    }
    fn verbose_comment_terminator(&self, _: char) -> bool {
        false
    }
    fn supports_possessive_quantifiers(&self) -> bool {
        true
    }
    fn final_line_terminators(&self, _: RegexFlags) -> &'static [&'static str] {
        &["\n"]
    }
    fn analyze(&self, _: &mut RegexAnalysis<'_>) {}
    fn analyze_admitted(
        &self,
        _: &mut RegexAnalysis<'_>,
        _: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(())
    }
}
fn qs6_parse(pattern: &str) -> Vec<Fact> {
    RegexParser::new(
        pattern,
        RegexFlags {
            dialect_flags: 0,
            dotall: false,
            multiline: false,
            ignorecase: false,
            ascii: false,
            verbose: false,
            complete: true,
        },
        false,
        &LiteralSyntax,
    )
    .parse()
}

#[test]
fn admitted_parser_character_buffer_refuses_without_leaking() {
    use crate::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    struct Owner {
        live: usize,
        limit: usize,
    }
    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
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
    let flags = RegexFlags {
        dialect_flags: 0,
        dotall: false,
        multiline: false,
        ignorecase: false,
        ascii: false,
        verbose: false,
        complete: true,
    };
    for limit in [0, 4096] {
        let mut owner = Owner { live: 0, limit };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let parser = RegexParser::new_with_admitted_chars(
                "aé",
                flags,
                false,
                &LiteralSyntax,
                &mut frame,
            );
            if limit == 0 {
                assert!(parser.is_err());
            } else {
                assert_eq!(parser.unwrap().chars, ['a', 'é']);
            }
        }
        assert_eq!(owner.live, 0);
    }
}

#[test]
fn qs6_finite_language_relations() {
    let patterns = ["a?", "b?", "a", "aa", "aaa", "ab", "ba", "(?:a|aa)"];
    let nfas = patterns.map(|p| RegexNfa::compile(&qs6_parse(p), 0, None).unwrap());
    // These finite languages are independently enumerated by CPython fullmatch.
    let languages: [&[&str]; 8] = [
        &["", "a"],
        &["", "b"],
        &["a"],
        &["aa"],
        &["aaa"],
        &["ab"],
        &["ba"],
        &["a", "aa"],
    ];
    for (i, left) in nfas.iter().enumerate() {
        for (j, right) in nfas.iter().enumerate() {
            let expected = languages[i]
                .iter()
                .any(|w| !w.is_empty() && languages[j].contains(w));
            assert_eq!(
                left.intersects_on_nonempty_string(right, &mut 65536)
                    .unwrap(),
                expected,
                "{i}, {j}"
            );
            for (k, pattern) in patterns.iter().enumerate() {
                let repeated = RegexNfa::compile(&qs6_parse(pattern), 0, None)
                    .unwrap()
                    .positive_closure()
                    .unwrap();
                let expected = languages[j].iter().any(|w| {
                    (1..w.len()).any(|split| {
                        if !languages[i].contains(&&w[..split]) {
                            return false;
                        }
                        // Independent word-break oracle for a positive closure.
                        let suffix = &w[split..];
                        let mut reachable = vec![false; suffix.len() + 1];
                        reachable[0] = true;
                        for offset in 0..suffix.len() {
                            if reachable[offset] {
                                for part in languages[k].iter().filter(|w| !w.is_empty()) {
                                    if suffix[offset..].starts_with(part) {
                                        reachable[offset + part.len()] = true;
                                    }
                                }
                            }
                        }
                        reachable[suffix.len()]
                    })
                });
                assert_eq!(
                    left.has_repartitioned_prefix(right, &repeated, &mut 65536)
                        .unwrap(),
                    expected,
                    "{i}, {j}, {k}"
                );
            }
        }
    }
}

#[test]
fn qs6_nfa_fork_and_resource_boundaries() {
    // Two one-character paths either reconverge on the same letter or
    // cannot synchronize. Starting at the fork itself also reaches it.
    for right in ['a', 'b'] {
        let nfa = RegexNfa {
            start: 0,
            end: 2,
            states: vec![
                NfaState {
                    transitions: vec![(CharacterSet::one('a'), 2)],
                    ..Default::default()
                },
                NfaState {
                    transitions: vec![(CharacterSet::one(right), 2)],
                    ..Default::default()
                },
                NfaState::default(),
            ],
        };
        let closures = nfa.epsilon_closures();
        assert_eq!(
            nfa.product_reaches_fork((0, 1), 2, &closures, &mut 65536)
                .unwrap(),
            right == 'a'
        );
        assert!(
            nfa.product_reaches_fork((2, 2), 2, &closures, &mut 65536)
                .unwrap()
        );
    }
    for count in [31, 32, 33] {
        let facts = qs6_parse(&format!("a{{{count}}}"));
        assert_eq!(RegexNfa::compile(&facts, 0, None).is_ok(), count <= 32);
    }
    // A linear 256-character language uses exactly the 512-state budget.
    // Redundant alternation wrappers must not consume its remaining states.
    for length in [255, 256, 257] {
        let facts = qs6_parse(&"a".repeat(length));
        assert_eq!(RegexNfa::compile(&facts, 0, None).is_ok(), length <= 256);
    }
    let mut unbounded = crate::analyzer::structural::admission::NoopStructuralAdmission;
    let mut builder = NfaBuilder {
        facts: &[],
        children: Vec::new(),
        selected_branch: None,
        capture_ids: &[],
        states: Vec::new(),
        admission: &mut unbounded,
    };
    for _ in 0..512 {
        builder.new_state().unwrap();
    }
    assert!(matches!(
        builder.new_state(),
        Err(NfaBuildStop::Nfa(NfaError::Budget))
    ));
    for depth in [126, 127, 128] {
        let facts = qs6_parse(&format!("{}a{}", "(".repeat(depth), ")".repeat(depth)));
        assert_eq!(
            facts
                .iter()
                .any(|f| f.kind == NormalizedKind::RegexIncomplete),
            depth >= 128
        );
    }
}

#[test]
fn qs6_multiple_repeat_is_incomplete() {
    for pattern in ["a**", "a*+*", "(ab){2}{3}"] {
        let facts = qs6_parse(pattern);
        assert!(
            facts
                .iter()
                .any(|f| f.construct.as_deref() == Some("nested-quantifier")),
            "{pattern}: {facts:?}"
        );
    }
}

#[test]
fn qs6_pending_fact_budget_reserves_incomplete_slot() {
    // Every repeated class member queues a diagnostic. Exercise the point
    // where parsed facts plus pending diagnostics exhaust the shared cap.
    for members in [2044, 2045, 2046, 2047, 2048] {
        let facts = qs6_parse(&format!("[{}]", "a".repeat(members)));
        assert!(facts.len() <= 4096, "members={members}: {}", facts.len());
        if members >= 2047 {
            assert!(
                facts
                    .iter()
                    .any(|f| f.construct.as_deref() == Some("regex-fact-budget")),
                "members={members}: {}",
                facts.len()
            );
        }
    }
}
