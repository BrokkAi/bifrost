pub use crate::analyzer::semantic_model::runtime_contracts::CsmiRuntimeContractsV2Payload;
pub use brokk_bifrost_semantic_api::analyzer::semantic_model::csmi::model::*;

#[cfg(test)]
mod profile_payload_tests {

    use crate::analyzer::semantic_model::csmi::model::*;
    use serde_json::json;

    #[test]
    fn value_transfer_attachment_round_trips() {
        let payload = CsmiValueTransferProfilePayload::Transfer(CsmiValueTransferAttachment {
            kind: CsmiValueTransferAttachmentKind::Transfer,
            transfer_kind: CsmiValueTransferKind::Move {
                invalidation: CsmiMoveInvalidation::Invalidated,
            },
            operation: CsmiValueTransferOperation::Unknown {
                limitation: CsmiProfileLimitation {
                    kind: CsmiProfileLimitationKind::UnresolvedIdentity,
                    message: None,
                },
            },
        });
        let value = serde_json::to_value(&payload).expect("payload serializes");
        assert_eq!(
            value,
            json!({
                "kind": "transfer",
                "transferKind": {"kind": "move", "invalidation": "invalidated"},
                "operation": {
                    "kind": "unknown",
                    "limitation": {"kind": "unresolved-identity"},
                },
            })
        );
        assert_eq!(
            serde_json::from_value::<CsmiValueTransferProfilePayload>(value)
                .expect("payload parses"),
            payload
        );
    }

    #[test]
    fn cpp_type_alias_round_trips() {
        let payload = CsmiCppProfilePayload::TypeAlias(CsmiCppTypeAliasFact {
            kind: CsmiCppTypeAliasKind::TypeAlias,
            language: CsmiCppProfileLanguage::Cpp,
            alias: "alias".to_string(),
            target: CsmiCppCanonicalType::Fundamental(CsmiCppFundamentalType {
                kind: CsmiCppFundamentalTypeKind::Fundamental,
                name: CsmiCppFundamentalTypeName::Char,
            }),
            resolution_context: CsmiCppResolutionContext {
                vocabulary: CsmiCCppResolutionVocabulary::CCppResolution,
                version: "0.1.0".to_string(),
                context_digest: "0".repeat(64),
                language: CsmiCppProfileLanguage::Cpp,
                header_closure: CsmiCompleteHeaderClosure::Complete,
            },
        });
        let value = serde_json::to_value(&payload).expect("payload serializes");
        assert_eq!(value["kind"], "type-alias");
        assert_eq!(value["language"], "c++");
        assert_eq!(
            serde_json::from_value::<CsmiCppProfilePayload>(value).expect("payload parses"),
            payload
        );
    }

    #[test]
    fn collection_flow_payload_round_trips_typed_projection() {
        let payload = CsmiCollectionFlowPayload {
            kind: CsmiCollectionFlowKind::CollectionFlow,
            callable: "normalize".to_owned(),
            receiver_substitution: None,
            roots: vec![CsmiCollectionFlowRoot {
                root: CsmiCollectionFlowBoundaryRoot::Input(CsmiInputBoundaryRoot::Parameter(
                    CsmiInputParameterRoot {
                        phase: CsmiInputPhase::Input,
                        role: CsmiParameterRootRole::Parameter,
                        position: 0,
                    },
                )),
                shape: CsmiCollectionFlowShape::Keyed {
                    key: Box::new(CsmiCollectionFlowShape::Value {
                        r#type: CsmiTypeExpression::Unknown(CsmiUnknownType {
                            kind: CsmiUnknownTypeKind::Unknown,
                        }),
                    }),
                    value: Box::new(CsmiCollectionFlowShape::Value {
                        r#type: CsmiTypeExpression::Unknown(CsmiUnknownType {
                            kind: CsmiUnknownTypeKind::Unknown,
                        }),
                    }),
                    entry_components: Some(vec![
                        CsmiCollectionFlowEntryComponent::Key,
                        CsmiCollectionFlowEntryComponent::Value,
                    ]),
                },
            }],
            transfers: vec![CsmiCollectionFlowTransfer {
                source: CsmiInputLocation {
                    root: CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot {
                        phase: CsmiInputPhase::Input,
                        role: CsmiParameterRootRole::Parameter,
                        position: 0,
                    }),
                    projection: Some(CsmiProjection {
                        scheme: CSMI_COLLECTION_FLOW_PROFILE_ID.to_owned(),
                        scheme_version: CSMI_COLLECTION_FLOW_PROFILE_VERSION.to_owned(),
                        steps: vec![
                            CsmiProjectionStep {
                                kind: "entry".to_owned(),
                                args: Some(serde_json::json!({
                                    "key": {"kind": "all"}
                                })),
                            },
                            CsmiProjectionStep {
                                kind: "entry-value".to_owned(),
                                args: None,
                            },
                        ],
                    }),
                },
                destination: CsmiOutputLocation {
                    root: CsmiOutputBoundaryRoot::Result(CsmiOutputResultRoot {
                        phase: CsmiOutputPhase::Output,
                        role: CsmiResultRootRole::Result,
                        position: 0,
                    }),
                    projection: None,
                },
            }],
            invocations: Vec::new(),
            sequence_effect: None,
        };
        let value = serde_json::to_value(&payload).expect("payload serializes");
        assert_eq!(value["kind"], "collection-flow");
        assert_eq!(
            value["transfers"][0]["source"]["projection"]["scheme"],
            CSMI_COLLECTION_FLOW_PROFILE_ID
        );
        assert_eq!(
            serde_json::from_value::<CsmiCollectionFlowPayload>(value).expect("payload parses"),
            payload
        );
    }

    fn callable_values_field_projection(steps: Vec<CsmiProjectionStep>) -> CsmiProjection {
        CsmiProjection {
            scheme: "csmi.structured-locations".to_owned(),
            scheme_version: "0.1.0".to_owned(),
            steps,
        }
    }

    fn callable_values_payload(projection: CsmiProjection) -> CsmiCallableValuesPayload {
        let field_location = |root, symbol: &str| CsmiInputLocation {
            root,
            projection: Some(callable_values_field_projection(vec![CsmiProjectionStep {
                kind: "field".to_owned(),
                args: Some(json!({"symbol": symbol})),
            }])),
        };
        CsmiCallableValuesPayload::CallbackInvocation {
            callable: "call".to_owned(),
            callback: CsmiInputLocation {
                root: CsmiInputBoundaryRoot::Capture(CsmiInputCaptureRoot {
                    phase: CsmiInputPhase::Input,
                    role: CsmiCaptureRootRole::Capture,
                    symbol: "capture".to_owned(),
                }),
                projection: Some(projection),
            },
            shape: CsmiCallableValuesShape {
                parameters: 2,
                results: 0,
            },
            arguments: vec![
                CsmiCallableValuesArgument::Unknown {
                    limitation: CsmiCallableValuesLimitation {
                        kind: "other".to_owned(),
                        diagnostic: Some(CsmiCallableValuesDiagnostic {
                            message: "argument unknown".to_owned(),
                            code: Some("origin.unknown".to_owned()),
                            details: Some(json!({"origin": ["call", 2], "extra": null})),
                        }),
                    },
                },
                CsmiCallableValuesArgument::Input {
                    source: field_location(
                        CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot {
                            phase: CsmiInputPhase::Input,
                            role: CsmiParameterRootRole::Parameter,
                            position: 1,
                        }),
                        "argument-field",
                    ),
                },
            ],
            timing: CsmiCallableValuesTiming::DuringCall,
            modality: CsmiCallableValuesModality::May,
        }
    }

    #[test]
    fn callable_values_preserve_diagnostics_compare_semantics_and_remap_symbols() {
        let mut payload =
            callable_values_payload(callable_values_field_projection(vec![CsmiProjectionStep {
                kind: "field".to_owned(),
                args: Some(json!({"symbol": "callback-field"})),
            }]));
        let wire = serde_json::to_value(&payload).expect("payload serializes");
        assert_eq!(wire["timing"], "during-call");
        assert_eq!(wire["modality"], "may");
        assert_eq!(
            wire["arguments"][0]["limitation"]["diagnostic"]["details"]["origin"],
            json!(["call", 2])
        );
        assert_eq!(
            wire["arguments"][0]["limitation"]["diagnostic"]["details"]["extra"],
            serde_json::Value::Null
        );
        assert_eq!(
            serde_json::from_value::<CsmiCallableValuesPayload>(wire).expect("payload parses"),
            payload
        );

        payload
            .remap_symbols(|symbol| Ok::<_, ()>(format!("native:{symbol}")))
            .expect("all callable and field symbols map");
        let remapped = serde_json::to_value(payload).expect("remapped payload serializes");
        assert_eq!(remapped["callable"], "native:call");
        assert_eq!(remapped["callback"]["root"]["symbol"], "native:capture");
        assert_eq!(
            remapped["callback"]["projection"]["steps"][0]["args"]["symbol"],
            "native:callback-field"
        );
        assert_eq!(
            remapped["arguments"][1]["source"]["projection"]["steps"][0]["args"]["symbol"],
            "native:argument-field"
        );
    }

    #[test]
    fn callable_values_unsupported_projection_fails_closed() {
        let first =
            callable_values_payload(callable_values_field_projection(vec![CsmiProjectionStep {
                kind: "field".to_owned(),
                args: Some(json!({"symbol": "field"})),
            }]));
        let mut other_prose = first.clone();
        if let CsmiCallableValuesPayload::CallbackInvocation { arguments, .. } = &mut other_prose
            && let CsmiCallableValuesArgument::Unknown { limitation } = &mut arguments[0]
        {
            limitation.diagnostic.as_mut().unwrap().message = "different words".to_owned();
            limitation.diagnostic.as_mut().unwrap().details = Some(json!({"different": true}));
        }
        assert_ne!(first, other_prose, "wire equality retains diagnostics");
        assert_eq!(first.semantic_equivalence(&other_prose), Some(true));

        let mut no_stable_code = first.clone();
        if let CsmiCallableValuesPayload::CallbackInvocation { arguments, .. } = &mut no_stable_code
            && let CsmiCallableValuesArgument::Unknown { limitation } = &mut arguments[0]
        {
            limitation.kind = "other".to_owned();
            limitation.diagnostic.as_mut().unwrap().code = None;
        }
        assert_eq!(first.semantic_equivalence(&no_stable_code), None);

        let invalid = [
            CsmiProjection {
                scheme: "csmi.other".to_owned(),
                ..callable_values_field_projection(vec![CsmiProjectionStep {
                    kind: "field".to_owned(),
                    args: Some(json!({"symbol": "field"})),
                }])
            },
            CsmiProjection {
                scheme_version: "9.9.9".to_owned(),
                ..callable_values_field_projection(vec![CsmiProjectionStep {
                    kind: "field".to_owned(),
                    args: Some(json!({"symbol": "field"})),
                }])
            },
            callable_values_field_projection(Vec::new()),
            callable_values_field_projection(vec![CsmiProjectionStep {
                kind: "entry".to_owned(),
                args: None,
            }]),
            callable_values_field_projection(
                (0..17)
                    .map(|_| CsmiProjectionStep {
                        kind: "field".to_owned(),
                        args: Some(json!({"symbol": "field"})),
                    })
                    .collect(),
            ),
        ];
        for projection in invalid {
            let mut payload = callable_values_payload(projection);
            let original = payload.clone();
            assert!(matches!(
                payload.remap_symbols(|symbol| Ok::<_, ()>(format!("native:{symbol}"))),
                Err(CsmiCallableValuesRemapError::UnsupportedProjection(_))
            ));
            assert_eq!(payload, original, "unsupported remap is atomic");
        }
    }
}
