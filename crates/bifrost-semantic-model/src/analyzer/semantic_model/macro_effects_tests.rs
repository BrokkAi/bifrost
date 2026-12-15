use super::*;
use serde_json::{Value, json};

fn source() -> Value {
    json!({
        "schema_version": SCHEMA_FEATURE_MACRO_EFFECTS,
        "pack_id":"test.macro-effects", "version":"1.0.0",
        "producer":{"name":"test","version":"1.0.0"},
        "language":"rust", "ecosystem":"cargo", "compatibility":{"toolchains":[]},
        "provenance":{"source":"test-only"}, "license":"MIT", "completeness":"partial",
        "safety":{"generated_code_only":false,"review_required":false},
        "shards":[{"id":"effects", "activation":[{"package":{"name":"test-crate","version":"=1.0.0"}}],
            "payload":{"kind":"declaration_facts","types":[],"members":[],"relations":[]},
            "macro_effects":[{"exported_path":["fail"], "library_name":"test_crate",
                "source":{"kind":"crates_io"}, "cfg":{"kind":"all_outcomes"},
                "evidence":{"id":"test-audit","versions":["1.0.0"]},
                "arms":[{"kind":"supported","syntax":"literal",
                    "operands":[{"name":"literal","evaluation":"always"}],
                    "calls":[{"callee":["crate","Error","new"],"arguments":[{"kind":"operand","name":"literal"}]}],
                    "effect":{"kind":"error_return","result":{"kind":"call_result","index":0}},
                    "payload":{"fresh_from":["literal"]}},
                    {"kind":"unsupported","syntax":"single_expression"}, {"kind":"unsupported","syntax":"catch_all"}]}]}]
    })
}

fn compile(value: Value) -> Result<CompiledSemanticModelPack, Vec<Diagnostic>> {
    let pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
    compile_pack(&pack, &CompilerOptions::default())
}

fn assert_code(value: Value, code: &str) {
    let errors = compile(value).unwrap_err();
    assert!(errors.iter().any(|d| d.code == code), "{code}: {errors:?}");
}

#[test]
fn macro_effects_wire_round_trip_and_version_gate() {
    let value = source();
    let compiled = compile(value.clone()).unwrap();
    let artifact = &compiled.shards[0];
    let decoded = decode_shard(
        &artifact.descriptor,
        &artifact.bytes,
        &DecodeLimits::default(),
    )
    .unwrap();
    let authored = artifact::authored_pack_from_compiled_shard(&decoded);
    assert_eq!(
        serde_json::to_value(&authored.shards[0].macro_effects).unwrap(),
        value["shards"][0]["macro_effects"]
    );
    assert_eq!(
        lowest_schema_version(&authored, &CompilerOptions::default()).unwrap(),
        SCHEMA_FEATURE_MACRO_EFFECTS
    );
    assert_eq!(
        super::producer::required_schema_version(SEMANTIC_MODEL_SCHEMA_VERSION, &authored.shards),
        SCHEMA_FEATURE_MACRO_EFFECTS
    );
    let mut old = value;
    old["schema_version"] = json!(STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION);
    assert!(
        compile(old)
            .unwrap_err()
            .iter()
            .any(|d| d.code == "macro_effects.schema_version")
    );
}

#[test]
fn macro_effects_reject_malformed_claims() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = source();
    v["language"] = json!("go");
    cases.push(("macro_effects.ecosystem", v));
    let mut v = source();
    v["shards"][0]["activation"][0]["package"]["version"] = json!("nonsense");
    cases.push(("macro_effects.selector", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["source"]["sha256"] = json!("BAD");
    cases.push(("macro_effects.source_hash", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["exported_path"] = json!(["bad::path"]);
    cases.push(("macro_effects.path", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"]
        .as_array_mut()
        .unwrap()
        .pop();
    cases.push(("macro_effects.catch_all", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][1]["syntax"] = json!("literal");
    cases.push(("macro_effects.duplicate_arm", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["calls"][0]["arguments"][0] =
        json!({"kind":"call_result","index":0});
    cases.push(("macro_effects.binding", v));
    let mut v = source();
    let claim = v["shards"][0]["macro_effects"][0].clone();
    v["shards"][0]["macro_effects"]
        .as_array_mut()
        .unwrap()
        .push(claim);
    cases.push(("macro_effects.duplicate_path", v));
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=2.0.0"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "2.0.0"]);
    v["shards"][0]["macro_effects"][0]["source"]["sha256"] = json!("a".repeat(64));
    cases.push(("macro_effects.source_version", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    cases.push(("macro_effects.evidence", v));
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["cfg"] = json!({"kind":"required","cfgs":[]});
    cases.push(("macro_effects.cfg", v));
    for (expected, value) in cases {
        let errors = compile(value).unwrap_err();
        assert!(
            errors.iter().any(|d| d.code == expected),
            "{expected}: {errors:?}"
        );
    }
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<AuthoredSemanticModelPack>(v).is_err());
}

#[test]
fn source_hash_requires_exact_version_and_unsupported_needs_no_evidence() {
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["source"]["sha256"] = json!("a".repeat(64));
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["source"] =
        json!({"kind":"verified_source","sha256":"b".repeat(64)});
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=2.0.0"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "2.0.0"]);
    v["shards"][0]["macro_effects"][0]["arms"][0]
        .as_object_mut()
        .unwrap()
        .remove("payload");
    v["shards"][0]["macro_effects"][0]["source"] =
        json!({"kind":"verified_source","sha256":"b".repeat(64)});
    assert!(
        compile(v)
            .unwrap_err()
            .iter()
            .any(|d| d.code == "macro_effects.source_version")
    );
    let mut v = source();
    v["shards"][0]["macro_effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    v["shards"][0]["macro_effects"][0]["arms"] =
        json!([{"kind":"unsupported","syntax":"catch_all"}]);
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    v["shards"][0]["macro_effects"][0]["arms"] =
        json!([{"kind":"unsupported","syntax":"catch_all"}]);
    compile(v).unwrap();
}

#[test]
fn old_wire_reader_rejects_new_shard_field() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OlderShard {
        #[allow(dead_code)]
        id: String,
        #[allow(dead_code)]
        activation: Value,
        #[allow(dead_code)]
        payload: Value,
    }
    assert!(serde_json::from_value::<OlderShard>(source()["shards"][0].clone()).is_err());
}

#[test]
fn conditional_arm_evaluates_message_only_on_failure() {
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0] = json!({
        "kind":"supported", "syntax":"condition_literal",
        "operands":[{"name":"condition","evaluation":"always"}, {"name":"literal","evaluation":"on_condition_false"}],
        "calls":[{"callee":["crate","Error","new"],"arguments":[{"kind":"operand","name":"literal"}]}],
        "effect":{"kind":"conditional_error_return","condition":"condition","result":{"kind":"call_result","index":0}}
    });
    compile(v.clone()).unwrap();
    v["shards"][0]["macro_effects"][0]["arms"][0]["operands"][1]["evaluation"] = json!("always");
    assert!(
        compile(v)
            .unwrap_err()
            .iter()
            .any(|d| d.code == "macro_effects.operands")
    );
}

#[test]
fn claims_reject_overlapping_versions_but_allow_disjoint_versions() {
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.5.0"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.5.0"]);
    v["shards"][0]["macro_effects"][0]["arms"][0]
        .as_object_mut()
        .unwrap()
        .remove("payload");
    let mut shard = v["shards"][0].clone();
    shard["id"] = json!("effects-other");
    shard["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.5.0"}},
        {"package":{"name":"test-crate","version":"=2.0.0"}}
    ]);
    shard["macro_effects"][0]["evidence"]["versions"] = json!(["1.5.0", "2.0.0"]);
    v["shards"].as_array_mut().unwrap().push(shard);
    assert!(
        compile(v.clone())
            .unwrap_err()
            .iter()
            .any(|d| d.code == "macro_effects.overlapping_claims")
    );
    v["shards"][1]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=2.0.0"}},
        {"package":{"name":"test-crate","version":"=3.0.0"}}
    ]);
    v["shards"][1]["macro_effects"][0]["evidence"]["versions"] = json!(["2.0.0", "3.0.0"]);
    compile(v).unwrap();
}

#[test]
fn macro_effects_schema_artifacts_match_wire_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let authored = authoring_json_schema();
    let manifest = compiled_manifest_json_schema();
    let authored_path = root.join(format!(
        "schemas/semantic-model-pack-v{SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION}.schema.json"
    ));
    let manifest_path = root.join(format!(
        "schemas/semantic-model-compiled-manifest-v{SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION}.schema.json"
    ));
    // The wire-contract golden that records the authoring-schema digest is a
    // private repository-root fixture; its own root suite checks it. This
    // crate test only compares the public schema artifacts.
    if std::env::var_os("BIFROST_BLESS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::write(&authored_path, &authored).unwrap();
        std::fs::write(&manifest_path, &manifest).unwrap();
    }
    assert_eq!(std::fs::read_to_string(authored_path).unwrap(), authored);
    assert_eq!(std::fs::read_to_string(manifest_path).unwrap(), manifest);
}

#[test]
fn format_arguments_are_a_single_bound_standard_macro_value() {
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"].as_array_mut().unwrap().insert(1, json!({
        "kind":"supported", "syntax":"format",
        "operands":[{"name":"format_template","evaluation":"always"},{"name":"format_arguments","evaluation":"always"}],
        "calls":[{"callee":["crate","private","format_err"],"arguments":[{"kind":"std_format_arguments","template":"format_template","arguments":"format_arguments"}]}],
        "effect":{"kind":"error_return","result":{"kind":"call_result","index":0}}
    }));
    let compiled = compile(v.clone()).unwrap();
    let shard = &compiled.shards[0];
    let decoded = decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default()).unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.macro_effects).unwrap(),
        v["shards"][0]["macro_effects"]
    );
    for bad in [
        json!({"kind":"operand","name":"format_arguments"}),
        json!({"kind":"std_format_arguments","template":"expression","arguments":"format_arguments"}),
        json!({"kind":"std_format_arguments","template":"format_template","arguments":"literal"}),
    ] {
        let mut bad_pack = v.clone();
        bad_pack["shards"][0]["macro_effects"][0]["arms"][1]["calls"][0]["arguments"][0] = bad;
        assert!(
            compile(bad_pack)
                .unwrap_err()
                .iter()
                .any(|d| d.code == "macro_effects.binding")
        );
    }
}

#[test]
fn csmi_export_refuses_to_drop_macro_effects() {
    let compiled = compile(source()).unwrap();
    let evidence = csmi::CsmiArtifactEvidence::new("pkg:cargo/test-crate@1.0.0", "a".repeat(64));
    let options = csmi::CsmiExportOptions::default();
    assert!(
        matches!(csmi::export_csmi_pack(&compiled, &evidence, &options), Err(csmi::CsmiExportError::Unsupported { path, .. }) if path == "shards.effects.macro_effects")
    );
    assert!(
        matches!(csmi::export_runtime_contracts_csmi_pack(&compiled, &options), Err(csmi::CsmiExportError::Unsupported { path, .. }) if path == "shards.effects.macro_effects")
    );
}

#[test]
fn ordered_calls_round_trip_previous_result_bindings() {
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["calls"] = json!([
        {"callee":["crate","Message","new"],"arguments":[{"kind":"operand","name":"literal"}]},
        {"callee":["crate","Error","wrap"],"arguments":[{"kind":"call_result","index":0}]}
    ]);
    v["shards"][0]["macro_effects"][0]["arms"][0]["effect"]["result"]["index"] = json!(1);
    let compiled = compile(v.clone()).unwrap();
    let shard = &compiled.shards[0];
    let decoded = decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default()).unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.macro_effects).unwrap(),
        v["shards"][0]["macro_effects"]
    );
}

#[test]
fn value_only_arm_can_return_a_bound_operand() {
    let mut value = source();
    value["shards"][0]["macro_effects"][0]["arms"][0]["calls"] = json!([]);
    value["shards"][0]["macro_effects"][0]["arms"][0]["effect"] =
        json!({"kind":"value_only","result":{"kind":"operand","name":"literal"}});
    // Forwarding an operand keeps its aliases, so no freshness claim.
    value["shards"][0]["macro_effects"][0]["arms"][0]
        .as_object_mut()
        .unwrap()
        .remove("payload");
    let compiled = compile(value.clone()).unwrap();
    let artifact = &compiled.shards[0];
    let decoded = decode_shard(
        &artifact.descriptor,
        &artifact.bytes,
        &DecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.macro_effects).unwrap(),
        value["shards"][0]["macro_effects"]
    );
}

#[test]
fn macro_effect_claims_live_in_their_own_shard() {
    compile(source()).unwrap();
    let mut v = source();
    v["shards"][0]["payload"]["types"] = json!([{
        "id":"type.fixture","name":"example.Fixture","type_kind":"class",
        "visibility":"public",
        "locator":{"kind":"artifact","path":"example/Fixture.class","symbol":"example.Fixture"}
    }]);
    assert_code(v, "macro_effects.shard_isolation");
    let mut v = source();
    v["shards"][0]["payload"] = json!({"kind":"procedure_summaries","summaries":[{
        "id":"summary.fixture",
        "target":{"path":"src/lib.rs","symbol":"fixture","parameter_count":0},
        "completeness":"partial","transfers":[]
    }]});
    assert_code(v, "macro_effects.shard_isolation");
    let mut v = source();
    v["shards"][0]["runtime_values"] = json!({"observations":[]});
    assert_code(v, "macro_effects.shard_isolation");
    let mut v = source();
    v["shards"][0]["payload"]["type_forwards"] = json!([{
        "name":"Forwarded","namespace":"Example","outer":null,
        "target":{"name":"Example","version":"1.0.0","culture":null,"public_key_token":null}
    }]);
    assert_code(v, "macro_effects.shard_isolation");
}

#[test]
fn payload_claims_are_explicit_fresh_bound_sources() {
    let value = source();
    let compiled = compile(value.clone()).unwrap();
    let artifact = &compiled.shards[0];
    let decoded = decode_shard(
        &artifact.descriptor,
        &artifact.bytes,
        &DecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.macro_effects).unwrap(),
        value["shards"][0]["macro_effects"]
    );
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"] = json!([
        {"kind":"supported","syntax":"literal",
         "operands":[{"name":"literal","evaluation":"always"}],
         "calls":[{"callee":["crate","Error","new"],"arguments":[{"kind":"operand","name":"literal"}]}],
         "effect":{"kind":"error_return","result":{"kind":"call_result","index":0}},
         "payload":{"fresh_from":["literal"]}},
        {"kind":"supported","syntax":"format",
         "operands":[{"name":"format_template","evaluation":"always"},{"name":"format_arguments","evaluation":"always"}],
         "calls":[{"callee":["crate","private","format_err"],"arguments":[{"kind":"std_format_arguments","template":"format_template","arguments":"format_arguments"}]}],
         "effect":{"kind":"value_only","result":{"kind":"call_result","index":0}},
         "payload":{"fresh_from":["format_template","format_arguments"]}},
        {"kind":"supported","syntax":"condition_format",
         "operands":[{"name":"condition","evaluation":"always"},{"name":"format_template","evaluation":"on_condition_false"},{"name":"format_arguments","evaluation":"on_condition_false"}],
         "calls":[{"callee":["crate","private","format_err"],"arguments":[{"kind":"std_format_arguments","template":"format_template","arguments":"format_arguments"}]}],
         "effect":{"kind":"conditional_error_return","condition":"condition","result":{"kind":"call_result","index":0}},
         "payload":{"fresh_from":["format_template","format_arguments"]}},
        {"kind":"unsupported","syntax":"single_expression"},
        {"kind":"unsupported","syntax":"catch_all"}
    ]);
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["payload"]["fresh_from"] = json!(["absent"]);
    assert_code(v, "macro_effects.payload");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["payload"]["fresh_from"] = json!([]);
    assert_code(v, "macro_effects.payload");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["payload"]["fresh_from"] =
        json!(["literal", "literal"]);
    assert_code(v, "macro_effects.payload");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][1] = json!({
        "kind":"supported","syntax":"single_expression",
        "operands":[{"name":"expression","evaluation":"always"}],
        "calls":[],
        "effect":{"kind":"value_only","result":{"kind":"operand","name":"expression"}},
        "payload":{"fresh_from":["expression"]}
    });
    assert_code(v, "macro_effects.payload_syntax");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][0]["calls"] = json!([]);
    v["shards"][0]["macro_effects"][0]["arms"][0]["effect"] =
        json!({"kind":"value_only","result":{"kind":"operand","name":"literal"}});
    assert_code(v, "macro_effects.payload_result");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["arms"][1]["payload"] = json!({"fresh_from":["expression"]});
    assert!(serde_json::from_value::<AuthoredSemanticModelPack>(v).is_err());
}

#[test]
fn selectors_reject_build_metadata() {
    let mut v = source();
    v["shards"][0]["activation"][0]["package"]["version"] = json!("=1.0.0+vendor");
    assert_code(v, "macro_effects.selector");
}

#[test]
fn pack_macro_claim_versions_are_budgeted() {
    let budget = super::validate::MAX_PACK_MACRO_CLAIM_VERSIONS;
    let versions = super::validate::MAX_MACRO_CLAIM_VERSIONS;
    let mut v = source();
    v["shards"][0]["activation"] = Value::Array(
        (0..versions)
            .map(|patch| json!({"package":{"name":"test-crate","version":format!("=1.0.{patch}")}}))
            .collect(),
    );
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(
        (0..versions)
            .map(|patch| format!("1.0.{patch}"))
            .collect::<Vec<_>>()
    );
    let claim = v["shards"][0]["macro_effects"][0].clone();
    let claims: Vec<Value> = (0..=budget / versions)
        .map(|index| {
            let mut claim = claim.clone();
            claim["exported_path"] = json!([format!("m{index}")]);
            claim["arms"] = json!([{"kind":"unsupported","syntax":"catch_all"}]);
            claim.as_object_mut().unwrap().remove("evidence");
            claim
        })
        .collect();
    v["shards"][0]["macro_effects"] = Value::Array(claims);
    assert_code(v, "macro_effects.claim_versions_budget");
}

#[test]
fn claim_version_lists_are_bounded() {
    let limit = super::validate::MAX_MACRO_CLAIM_VERSIONS;
    let versions: Vec<String> = (0..=limit).map(|patch| format!("1.0.{patch}")).collect();
    let mut v = source();
    v["shards"][0]["activation"] = Value::Array(
        versions
            .iter()
            .map(|version| json!({"package":{"name":"test-crate","version":format!("={version}")}}))
            .collect(),
    );
    assert_code(v, "macro_effects.selector");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(versions);
    assert_code(v, "macro_effects.evidence_versions");
}

#[test]
fn an_exact_set_with_prerelease_versions_is_not_an_overlap_with_itself() {
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.2.0-alpha"}},
        {"package":{"name":"test-crate","version":"=1.2.0"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.2.0-alpha", "1.2.0"]);
    compile(v.clone()).unwrap();
    let mut other = v["shards"][0].clone();
    other["id"] = json!("effects-other");
    other["activation"] = json!([{"package":{"name":"test-crate","version":"=1.2.0-alpha"}}]);
    other["macro_effects"][0]["evidence"]["versions"] = json!(["1.2.0-alpha"]);
    v["shards"].as_array_mut().unwrap().push(other);
    assert_code(v, "macro_effects.overlapping_claims");
}

#[test]
fn payload_claims_require_source_evidence() {
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.1"]);
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.1"]);
    v["shards"][0]["macro_effects"][0]["source"] =
        json!({"kind":"verified_source","sha256":"b".repeat(64)});
    assert_code(v, "macro_effects.source_version");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["source"]["sha256"] = json!("a".repeat(64));
    compile(v).unwrap();
}

#[test]
fn version_ranges_are_rejected_as_macro_effect_selectors() {
    for range in [">=1.0.0, <2.0.0", "^1.0", "~1.2", "*"] {
        let mut v = source();
        v["shards"][0]["activation"][0]["package"]["version"] = json!(range);
        v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "2.0.0"]);
        assert_code(v, "macro_effects.selector");
    }
}

#[test]
fn exact_version_sets_must_be_audited_and_ordered() {
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.1"]);
    assert_code(v, "macro_effects.evidence_versions");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.1", "1.0.0"]);
    assert_code(v, "macro_effects.evidence_versions");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.0"]);
    assert_code(v, "macro_effects.evidence_versions");
    let mut v = source();
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!([]);
    assert_code(v, "macro_effects.evidence_versions");
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.1", "2.0.0"]);
    compile(v).unwrap();
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0"]);
    assert_code(v, "macro_effects.evidence_versions");
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.0"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0"]);
    assert_code(v, "macro_effects.selector");
}

#[test]
fn library_name_is_a_rust_crate_identifier() {
    compile(source()).unwrap();
    for name in ["any-how", "1anyhow", "crate", "self", "", "über"] {
        let mut v = source();
        v["shards"][0]["macro_effects"][0]["library_name"] = json!(name);
        assert_code(v, "macro_effects.library_name");
    }
    let mut v = source();
    v["shards"][0]["macro_effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("library_name");
    assert!(serde_json::from_value::<AuthoredSemanticModelPack>(v).is_err());
}

#[test]
fn macro_effects_change_the_shard_semantic_digest() {
    let first = compile(source()).unwrap();
    let mut changed = source();
    changed["shards"][0]["macro_effects"][0]["library_name"] = json!("test_crate_other");
    let second = compile(changed).unwrap();
    let limits = DecodeLimits::default();
    let first_shard =
        decode_shard(&first.shards[0].descriptor, &first.shards[0].bytes, &limits).unwrap();
    let second_shard = decode_shard(
        &second.shards[0].descriptor,
        &second.shards[0].bytes,
        &limits,
    )
    .unwrap();
    let first_digest = artifact::semantic_digest(&first_shard).unwrap();
    let second_digest = artifact::semantic_digest(&second_shard).unwrap();
    assert_ne!(first_digest, second_digest);
    assert_eq!(first.shards[0].descriptor.semantic_sha256, first_digest);
    assert_ne!(
        first.shards[0].descriptor.semantic_sha256,
        second.shards[0].descriptor.semantic_sha256
    );
}

#[test]
fn root_type_namespace_facts_are_vacant_and_single_segment() {
    let mut value = source();
    value["shards"][0]["macro_effects"][0]["root_type_namespace"] = json!({
        "vacant": true,
        "established_by": "source audit of src/lib.rs root and its re-exports"
    });
    let compiled = compile(value.clone()).unwrap();
    let artifact = &compiled.shards[0];
    let decoded = decode_shard(
        &artifact.descriptor,
        &artifact.bytes,
        &DecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&decoded.macro_effects).unwrap(),
        value["shards"][0]["macro_effects"]
    );
    let mut v = value.clone();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.1"]);
    compile(v).unwrap();
    let mut v = value.clone();
    v["shards"][0]["macro_effects"][0]["exported_path"] = json!(["fail", "inner"]);
    assert_code(v, "macro_effects.root_type_namespace_path");
    let mut v = value.clone();
    v["shards"][0]["macro_effects"][0]["root_type_namespace"]["vacant"] = json!(false);
    assert_code(v, "macro_effects.root_type_namespace");
    let mut v = value.clone();
    v["shards"][0]["macro_effects"][0]["root_type_namespace"]["established_by"] = json!("");
    assert_code(v, "macro_effects.root_type_namespace");
    let mut v = value.clone();
    v["shards"][0]["macro_effects"][0]["root_type_namespace"]
        .as_object_mut()
        .unwrap()
        .remove("established_by");
    assert!(serde_json::from_value::<AuthoredSemanticModelPack>(v).is_err());
    let mut v = source();
    v["shards"][0]["activation"] = json!([
        {"package":{"name":"test-crate","version":"=1.0.0"}},
        {"package":{"name":"test-crate","version":"=1.0.1"}}
    ]);
    v["shards"][0]["macro_effects"][0]["evidence"]["versions"] = json!(["1.0.0", "1.0.1"]);
    v["shards"][0]["macro_effects"][0]["root_type_namespace"] =
        json!({"vacant": true, "established_by": "source audit"});
    v["shards"][0]["macro_effects"][0]["source"] =
        json!({"kind":"verified_source","sha256":"b".repeat(64)});
    assert_code(v, "macro_effects.source_version");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21592: a complete modeled summary with an undeclared callable formal closed procedure effects"
)]
fn callable_formal_requires_schema_and_role() {
    let mut pack = source();
    pack["completeness"] = json!("complete");
    pack["schema_version"] = json!(52);
    pack["shards"][0]
        .as_object_mut()
        .unwrap()
        .remove("macro_effects");
    pack["shards"][0]["payload"] = json!({"kind":"procedure_summaries","summaries":[{
        "id":"summary.fixture", "target":{"path":"src/lib.rs","symbol":"fixture",
          "parameter_count":1,"formals":[{"name":"callback","callable":true}]},
        "completeness":"complete","transfers":[]
    }]});
    assert_code(pack.clone(), "summary.uncovered_callable_formal");
    pack["shards"][0]["payload"]["summaries"][0]["completeness"] = json!("partial");
    pack["shards"][0]["payload"]["summaries"][0]["concurrency_effects"] =
        json!([{"kind":"unsupported", "protocol":"callback"}]);
    compile(pack.clone()).unwrap();
    pack["schema_version"] = json!(51);
    assert_code(pack.clone(), "summary.callable_formals_schema_version");
    pack["schema_version"] = json!(52);
    pack["shards"][0]["payload"]["summaries"][0]["completeness"] = json!("complete");
    let summary = &mut pack["shards"][0]["payload"]["summaries"][0];
    summary["target"]["parameter_count"] = json!(2);
    summary["target"]["has_receiver"] = json!(true);
    summary["target"]["formals"] = json!([
        {"name":"visitor","callable":true}, {"name":"other","callable":true}
    ]);
    summary["concurrency_effects"] = json!([
        {"kind":"sync_map","map":{"kind":"receiver"},"operation":"range"}
    ]);
    assert_code(pack.clone(), "summary.uncovered_callable_formal");
    let summary = &mut pack["shards"][0]["payload"]["summaries"][0];
    summary["target"]["parameter_count"] = json!(1);
    summary["target"]["has_receiver"] = json!(false);
    summary["target"]["formals"] = json!([{"name":"callback","callable":true}]);
    summary["concurrency_effects"] = json!([
        {"kind":"task_spawn","callable":{"kind":"parameter","ordinal":0,"path":[{"tuple":0}]}}
    ]);
    assert_code(pack.clone(), "summary.uncovered_callable_formal");
    pack["shards"][0]["payload"]["summaries"][0]["concurrency_effects"][0]["callable"] =
        json!({"kind":"parameter","ordinal":0});
    compile(pack).unwrap();
}
