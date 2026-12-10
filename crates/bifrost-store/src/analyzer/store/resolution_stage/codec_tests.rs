use super::*;
use brokk_bifrost_test_macros::hardwon;

fn runtime_path(
    variables: [Option<StackVariableId>; 3],
    completion: ResolutionCompletion,
) -> PartialPath {
    let foreign = BindingNodeId::local((1 << 22) + 3, 11);
    let context = BindingNodeId::context_local((1 << 53) + 13);
    let shared = SemanticId::shared_name(SharedNameId::per_request(19));
    let local = SemanticId::local((1 << 22) + 7, 17);
    let operation = SemanticId::operation_local((1 << 53) + 23);
    let start = EndpointSignature::new_scoped(
        BindingNodeId::context_local(29),
        StackPattern::new(
            vec![
                PartialScopedSymbol::scoped(
                    shared,
                    StackPattern::new(vec![foreign, context], variables[0]),
                ),
                PartialScopedSymbol::unscoped(local),
                PartialScopedSymbol::scoped(operation, StackPattern::closed(Vec::new())),
            ],
            variables[1],
        ),
        StackPattern::new(vec![BindingNodeId::universal_root(), foreign], variables[0]),
    );
    let end = EndpointSignature::new_scoped(
        BindingNodeId::local(31, 37),
        StackPattern::new(
            vec![
                PartialScopedSymbol::scoped(
                    SemanticId::context_local(41),
                    StackPattern::new(vec![context, foreign], variables[2]),
                ),
                PartialScopedSymbol::scoped(shared, StackPattern::new(vec![foreign], variables[0])),
            ],
            variables[1],
        ),
        StackPattern::new(vec![context], variables[2]),
    );
    let precedence = ALL_PRECEDENCE_TIERS
        .iter()
        .enumerate()
        .map(|(index, &tier)| PrecedenceStep {
            tier,
            ordinal: u32::MAX - u32::try_from(index).unwrap(),
            semantic: [shared, local, operation][index % 3],
        })
        .collect::<Vec<_>>();
    let mut witness = vec![
        WitnessStep::Node(foreign),
        WitnessStep::Node(context),
        WitnessStep::Candidate {
            semantic: shared,
            outcome: CandidateOutcome::Selected,
        },
    ];
    witness.extend(
        ALL_REJECTION_REASONS
            .iter()
            .map(|&reason| WitnessStep::Candidate {
                semantic: operation,
                outcome: CandidateOutcome::Rejected(reason),
            }),
    );
    witness.extend(
        ALL_BOUNDARY_STATUSES
            .iter()
            .map(|&status| WitnessStep::Boundary {
                semantic: local,
                status,
            }),
    );
    PartialPath::new(start, end, precedence, witness, completion)
}

fn round_trip(path: &PartialPath) -> PartialPath {
    decode_path(
        encode_node(path.start().node()),
        encode_node(path.end().node()),
        &encode_path(path).unwrap(),
    )
    .unwrap()
}

#[test]
fn rust_lexical_shadowability_round_trips_and_old_paths_fail_closed() {
    let unrecorded = runtime_path([None; 3], ResolutionCompletion::Complete);
    let restored = round_trip(&unrecorded);
    assert_eq!(restored.rust_lexical_shadowability(), None);
    assert!(restored.rust_lexically_shadowable());
    assert!(!format!("{restored:?}").contains("rust_lexically_shadowable"));
    let path = runtime_path([None; 3], ResolutionCompletion::Complete)
        .with_rust_lexically_shadowable(false);
    assert!(!round_trip(&path).rust_lexically_shadowable());
    assert_eq!(round_trip(&path).rust_lexical_shadowability(), Some(false));
    let mut body: Value = serde_json::from_str(&encode_path(&path).unwrap()).unwrap();
    body.as_array_mut().unwrap().truncate(15);
    let legacy = decode_path(
        encode_node(path.start().node()),
        encode_node(path.end().node()),
        &body.to_string(),
    )
    .unwrap();
    assert!(legacy.rust_lexically_shadowable());
    assert_eq!(legacy.rust_lexical_shadowability(), None);
    body.as_array_mut().unwrap().push(json!(2));
    assert!(
        decode_path(
            encode_node(path.start().node()),
            encode_node(path.end().node()),
            &body.to_string()
        )
        .unwrap_err()
        .is_corrupt()
    );
}

#[test]
#[hardwon(
    "#9002: repeated lexical uses of one source row lost their addressed occurrence during stage round trip"
)]
fn lexical_occurrences_round_trip_with_exact_address() {
    let reason = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(31, 19));
    let path = runtime_path(
        [None, None, None],
        ResolutionCompletion::incomplete([reason]),
    );
    let record = LexicalChoiceRecord {
        source_fragment: BindingFragmentId::at_ordinal(31),
        source_path: PartialPathId::local(31, 9),
        reason,
        owner: path.start().node(),
        precedence: path.precedence()[..1].to_vec().into_boxed_slice(),
        segment_position: 0,
    };
    let path = path
        .with_lexical_choice(record.clone(), false)
        .with_lexical_choice(record, true);
    let decoded = round_trip(&path);
    assert_eq!(decoded, path);
    assert_eq!(decoded.lexical_choices().len(), 2);
    assert_eq!(decoded.addressed_lexical_choice(), Some(1));
}

fn all_reasons() -> Vec<ResolutionIncompleteReason> {
    let mut reasons = vec![
        ResolutionIncompleteReason::CyclicExpansion(PartialPathId::local((1 << 22) + 43, 47)),
        ResolutionIncompleteReason::CyclicExpansion(PartialPathId::operation_local((1 << 53) + 53)),
        ResolutionIncompleteReason::CyclicExpansion(PartialPathId::context_local(59)),
        ResolutionIncompleteReason::UnmountedFile {
            fragment: BindingFragmentId::at_ordinal(61),
        },
    ];
    for semantic in [
        SemanticId::local((1 << 22) + 67, 71),
        SemanticId::operation_local((1 << 53) + 73),
        SemanticId::context_local((1 << 53) + 79),
        SemanticId::shared_name(SharedNameId::interned(83)),
        SemanticId::shared_name(SharedNameId::per_request(89)),
    ] {
        reasons.extend([
            ResolutionIncompleteReason::InconsistentPrecedence(semantic),
            ResolutionIncompleteReason::UnsupportedSemantic(semantic),
            ResolutionIncompleteReason::CyclicPrefixDependency(semantic),
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic),
            ResolutionIncompleteReason::ReceiverSubclassObligation(semantic),
        ]);
        reasons.extend(ALL_BOUNDARY_STATUSES.iter().map(|&status| {
            ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status,
                provenance: None,
            }
        }));
    }
    reasons
}

#[test]
fn rust_boundary_provenance_roundtrips_and_legacy_is_unproven() {
    let semantic = SemanticId::operation_local(17);
    let status = ALL_BOUNDARY_STATUSES[0];
    let legacy = json!([[
        2,
        encode_semantic(semantic),
        code(ALL_BOUNDARY_STATUSES, status)
    ]]);
    let expected = ResolutionCompletion::incomplete([ResolutionIncompleteReason::OpenBoundary {
        semantic,
        status,
        provenance: None,
    }]);
    assert_eq!(
        decode_completion(Some(&legacy.to_string())).unwrap(),
        expected
    );
    for kind in [
        RustOpenBoundaryKind::StdPrelude,
        RustOpenBoundaryKind::ExternPrelude,
        RustOpenBoundaryKind::AbsoluteStandard,
    ] {
        for krate in [
            RustStandardCrate::Std,
            RustStandardCrate::Core,
            RustStandardCrate::Alloc,
        ] {
            let value =
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status,
                    provenance: Some(RustOpenBoundaryProvenance { kind, krate }),
                }]);
            let encoded = encode_completion(&value).unwrap();
            assert_eq!(decode_completion(encoded.as_deref()).unwrap(), value);
        }
    }
    for invalid in [json!([0]), json!([3, 0]), json!([0, 3]), json!("invalid")] {
        let value = json!([[
            2,
            encode_semantic(semantic),
            code(ALL_BOUNDARY_STATUSES, status),
            invalid
        ]]);
        assert!(
            decode_completion(Some(&value.to_string()))
                .unwrap_err()
                .is_corrupt()
        );
    }
}

#[test]
fn scalar_cells_preserve_runtime_domains_and_integer_precision() {
    for ordinal in [
        0,
        7,
        (1 << 22) + 1,
        BindingFragmentId::unmounted().ordinal() - 1,
    ] {
        for key in [0, 1, 101, u32::MAX] {
            let semantic = SemanticId::local(ordinal, key);
            let node = BindingNodeId::local(ordinal, key);
            let path = PartialPathId::local(ordinal, key);
            assert_eq!(decode_semantic(encode_semantic(semantic)), semantic);
            assert_eq!(decode_node(encode_node(node)), node);
            assert_eq!(decode_path_id(encode_path_id(path)), path);
        }
    }
    for number in [0, 1, (1 << 53) + 1, CONTEXT_BASE - 1] {
        for semantic in [
            SemanticId::operation_local(number),
            SemanticId::context_local(number),
        ] {
            assert_eq!(decode_semantic(encode_semantic(semantic)), semantic);
        }
        for node in [
            BindingNodeId::operation_local(number),
            BindingNodeId::context_local(number),
        ] {
            assert_eq!(decode_node(encode_node(node)), node);
        }
        for path in [
            PartialPathId::operation_local(number),
            PartialPathId::context_local(number),
        ] {
            assert_eq!(decode_path_id(encode_path_id(path)), path);
        }
    }
    for shared in [
        SharedNameId::interned(1),
        SharedNameId::interned(i64::from(SharedNameId::PER_REQUEST_BASE - 1)),
        SharedNameId::per_request(0),
        SharedNameId::per_request(SharedNameId::PER_REQUEST_BASE - 1),
    ] {
        let semantic = SemanticId::shared_name(shared);
        assert_eq!(encode_semantic(semantic), -i64::from(shared.get()));
        assert_eq!(decode_semantic(encode_semantic(semantic)), semantic);
    }
    assert_eq!(
        decode_node(encode_node(BindingNodeId::universal_root())),
        BindingNodeId::universal_root()
    );
}

#[test]
fn alpha_variables_keep_nested_aliases_across_both_endpoints() {
    let variables = [
        StackVariableId::local(97, 101),
        StackVariableId::operation_local((1 << 53) + 103),
        StackVariableId::context_local(107),
    ];
    for a in 0..3 {
        for b in 0..3 {
            for c in 0..3 {
                let original = runtime_path(
                    [Some(variables[a]), Some(variables[b]), Some(variables[c])],
                    ResolutionCompletion::Complete,
                );
                let decoded = round_trip(&original);
                // The model's alpha normalizer is independent of stage encoding.
                assert_eq!(
                    original.stack_effect_alpha_key_with_poll(&mut || false),
                    decoded.stack_effect_alpha_key_with_poll(&mut || false)
                );
                assert_eq!(original.precedence(), decoded.precedence());
                assert_eq!(original.witness(), decoded.witness());
                assert_eq!(original.completion(), decoded.completion());
            }
        }
    }
    let aliased = runtime_path([Some(variables[0]); 3], ResolutionCompletion::Complete);
    let split = runtime_path(
        [Some(variables[0]), Some(variables[1]), Some(variables[2])],
        ResolutionCompletion::Complete,
    );
    assert_ne!(
        round_trip(&aliased).stack_effect_alpha_key_with_poll(&mut || false),
        round_trip(&split).stack_effect_alpha_key_with_poll(&mut || false)
    );
}

#[test]
fn root_requests_retain_foreign_context_shared_and_proper_prefix_cells() {
    let cancellation = CancellationToken::new();
    let semantics = [
        SemanticId::local(7, 1),
        SemanticId::local((1 << 22) + 109, 113),
        SemanticId::operation_local((1 << 53) + 127),
        SemanticId::context_local((1 << 53) + 131),
        SemanticId::shared_name(SharedNameId::per_request(137)),
    ];
    for length in 0..=semantics.len() {
        for tail in [None, Some(StackVariableId::operation_local(0))] {
            let symbols = semantics[..length]
                .iter()
                .enumerate()
                .map(|(index, &semantic)| {
                    if index % 2 == 0 {
                        PartialScopedSymbol::unscoped(semantic)
                    } else {
                        PartialScopedSymbol::scoped(
                            semantic,
                            StackPattern::closed(vec![BindingNodeId::local(139, 149)]),
                        )
                    }
                })
                .collect::<Vec<_>>();
            let request = BatchCandidateRequest::new(
                151,
                EndpointSignature::new_scoped(
                    BindingNodeId::universal_root(),
                    StackPattern::new(symbols, tail),
                    StackPattern::closed(Vec::new()),
                ),
            );
            let encoded = root_candidate_request(157, &request, &cancellation).unwrap();
            let request_cells: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(request_cells[0], json!(157));
            assert_eq!(request_cells[2], json!(i64::from(tail.is_some())));
            assert_eq!(request_cells[3], json!(1));
            let expected = semantics[..length]
                .iter()
                .enumerate()
                .map(|(index, semantic)| match semantic.shared_name_id() {
                    Some(shared) => json!([null, shared.get(), index % 2]),
                    None => json!([semantic.get(), null, index % 2]),
                })
                .collect::<Vec<_>>();
            let key = request_cells[1].as_str().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(key).unwrap(),
                Value::Array(expected.clone())
            );
            let boundaries = request_cells[4].as_array().unwrap();
            assert_eq!(boundaries.len(), length);
            for (prefix_length, boundary) in boundaries.iter().enumerate() {
                let offset = usize::try_from(boundary.as_u64().unwrap()).unwrap();
                let prefix = format!("{}]", &key[..offset]);
                assert_eq!(
                    serde_json::from_str::<Value>(&prefix).unwrap(),
                    json!(expected[..prefix_length])
                );
            }
        }
    }
    cancellation.cancel();
    let request = BatchCandidateRequest::new(
        0,
        runtime_path([None; 3], ResolutionCompletion::Complete)
            .start()
            .clone(),
    );
    assert!(root_candidate_request(0, &request, &cancellation).is_none());
}

#[test]
#[hardwon("#11510: reader-local Unclassified completion must not acquire a private stage tag")]
fn unclassified_completion_and_path_are_rejected_before_staging() {
    let reason = ResolutionIncompleteReason::Unclassified(SemanticId::context_local(47));
    let completion = ResolutionCompletion::incomplete([reason]);
    assert!(encode_completion(&completion).is_err());
    let path = runtime_path([None; 3], completion);
    assert!(encode_path(&path).is_err());
    let fragment = crate::analyzer::resolution::LoweredResolutionFragment::new_for_test(
        BindingFragmentId::at_ordinal(0),
        crate::analyzer::Language::Rust,
        vec![],
        vec![(PartialPathId::local(0, 1), path)],
    );
    assert!(
        super::super::lexical::prepare_lexical_fragment(&fragment, &CancellationToken::default(),)
            .is_err()
    );
    // Lexical-choice metadata carries its own reason independently of the
    // main path completion; it must not bypass the same typed rejection.
    let path = runtime_path([None; 3], ResolutionCompletion::Complete);
    let record = LexicalChoiceRecord {
        source_fragment: BindingFragmentId::at_ordinal(31),
        source_path: PartialPathId::local(31, 9),
        reason,
        owner: path.start().node(),
        precedence: path.precedence()[..1].to_vec().into_boxed_slice(),
        segment_position: 0,
    };
    assert!(encode_path(&path.with_lexical_choice(record, true)).is_err());
}

#[test]
fn malformed_nested_cells_are_rejected() {
    let original = runtime_path([None; 3], ResolutionCompletion::Complete);
    let body: Value = serde_json::from_str(&encode_path(&original).unwrap()).unwrap();
    let mut invalid_scope = body.clone();
    invalid_scope[0][0][1][0] = json!(-1);
    let mut fractional_semantic = body.clone();
    fractional_semantic[0][0][0] = json!(1.5);
    let mut negative_variable = body;
    negative_variable[0][0][2] = json!(-1);
    for invalid in [invalid_scope, fractional_semantic, negative_variable] {
        let error = decode_path(
            encode_node(original.start().node()),
            encode_node(original.end().node()),
            &invalid.to_string(),
        )
        .unwrap_err();
        assert!(error.is_corrupt(), "{invalid}: {error:?}");
    }
    for invalid in [
        "null",
        "123",
        "[null]",
        "[[]]",
        "[[\"bogus\",0]]",
        "[[0,\"bogus\"]]",
        "[[2,0,\"bogus\"]]",
        "[[8,1]]",
        "[[0,-1]]",
        "[[1,0,0]]",
        "[[2,0]]",
        "[[6,-1]]",
    ] {
        let result = decode_completion(Some(invalid));
        assert!(
            matches!(&result, Err(error) if error.is_corrupt()),
            "invalid completion {invalid}: {result:?}"
        );
    }
    for reason in [
        ResolutionIncompleteReason::Cancelled,
        ResolutionIncompleteReason::TimeBudgetExceeded(SemanticId::context_local(47)),
    ] {
        let completion = ResolutionCompletion::incomplete([reason]);
        let encoded = encode_completion(&completion).unwrap();
        assert_eq!(decode_completion(encoded.as_deref()).unwrap(), completion);
    }
}

#[test]
fn nested_paths_round_trip_against_original_structured_values() {
    let empty_endpoint = EndpointSignature::new_scoped(
        BindingNodeId::universal_root(),
        StackPattern::closed(Vec::new()),
        StackPattern::closed(Vec::new()),
    );
    let empty = PartialPath::new(
        empty_endpoint.clone(),
        empty_endpoint,
        Vec::new(),
        Vec::new(),
        ResolutionCompletion::Complete,
    );
    assert_eq!(round_trip(&empty), empty);
    let completions = [
        ResolutionCompletion::Complete,
        ResolutionCompletion::incomplete(all_reasons()),
    ];
    for completion in completions {
        let closed = runtime_path([None; 3], completion.clone());
        assert_eq!(round_trip(&closed), closed);
        let canonical = runtime_path(
            [
                Some(StackVariableId::operation_local(0)),
                Some(StackVariableId::operation_local(1)),
                Some(StackVariableId::operation_local(2)),
            ],
            completion,
        );
        assert_eq!(round_trip(&canonical), canonical);
        assert_eq!(
            decode_endpoint(
                encode_node(canonical.start().node()),
                &encode_endpoint(canonical.start())
            )
            .unwrap(),
            *canonical.start()
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15587: reserved unmounted completion coordinates panicked local ID decoding"
)]
fn unmounted_completion_coordinates_fail_closed() {
    let payload = i64::from(BindingFragmentId::unmounted().ordinal()) << 32;
    for tag in [0, 1] {
        let cell = json!([[tag, payload]]).to_string();
        let error = decode_completion(Some(&cell)).unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15587: a negative persisted witness candidate outcome panicked the stage reader"
)]
fn negative_witness_candidate_outcomes_fail_closed() {
    let path = runtime_path([None; 3], ResolutionCompletion::Complete);
    for outcome in [i64::MIN, -1] {
        let mut body: Value = serde_json::from_str(&encode_path(&path).unwrap()).unwrap();
        body[9] = json!([[1, 0, outcome]]);
        let error = decode_path(
            encode_node(path.start().node()),
            encode_node(path.end().node()),
            &body.to_string(),
        )
        .unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15587: an unknown persisted witness step tag panicked the stage reader"
)]
fn unknown_witness_step_tags_fail_closed() {
    let path = runtime_path([None; 3], ResolutionCompletion::Complete);
    let mut body: Value = serde_json::from_str(&encode_path(&path).unwrap()).unwrap();
    body[9] = json!([[99, 0, 0]]);
    let error = decode_path(
        encode_node(path.start().node()),
        encode_node(path.end().node()),
        &body.to_string(),
    )
    .unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15702: persisted stage lexical choice completion cardinality panicked path decoding"
)]
fn corrupt_stage_lexical_choice_completion_cardinality_fails_closed() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute_batch(super::super::rows::schema_sql())
        .unwrap();
    let body = json!([
        [],
        null,
        [],
        null,
        [],
        null,
        [],
        null,
        [],
        [],
        null,
        0,
        null,
        [[[0, 0, 0, 0, [], [[3, 0]]]], null, 1]
    ]);
    conn.execute("INSERT INTO selected_resolution_stage_paths(host_ordinal,producer_id,path,start_node,end_node,start_lead_scoped,end_lead_scoped,body) VALUES(0,1,0,0,0,0,0,jsonb(?1))", [body.to_string()]).unwrap();
    let read = || {
        let body: String = conn
            .query_row(
                "SELECT json(body) FROM selected_resolution_stage_paths",
                [],
                |row| row.get(0),
            )
            .unwrap();
        decode_path(0, 0, &body)
    };
    assert_eq!(read().unwrap().lexical_choices().len(), 1);
    for completion in [json!([]), json!([[3, 0], [3, 0]]), Value::Null] {
        conn.execute("UPDATE selected_resolution_stage_paths SET body=jsonb_set(body,'$[13][0][0][5]',jsonb(?1))", [completion.to_string()]).unwrap();
        let error = read().unwrap_err();
        assert!(error.is_corrupt(), "{completion}: {error:?}");
    }
}
