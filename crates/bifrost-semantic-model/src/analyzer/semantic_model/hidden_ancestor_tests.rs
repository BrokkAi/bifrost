use super::*;
use serde_json::{Value, json};

fn pack() -> Value {
    json!({
        "schema_version": 48,
        "pack_id":"test.hidden", "version":"1.0.0",
        "producer":{"name":"test","version":"1.0.0"},
        "language":"java", "ecosystem":"maven", "compatibility":{"toolchains":[]},
        "provenance":{"source":"test-only"}, "license":"MIT", "completeness":"partial",
        "safety":{"generated_code_only":false,"review_required":false},
        "shards":[{"id":"declarations", "activation":[{"package":{"name":"test","version":"=1.0.0"}}],
            "payload":{"kind":"declaration_facts","types":[{
                "id":"type.hidden", "name":"example.Hidden", "type_kind":"class", "visibility":"private",
                "locator":{"kind":"artifact","path":"example/Hidden.class","symbol":"example.Hidden"},
                "jvm_hierarchy_only":{"module":"example.module","package":"example","enclosing":[],"declaration":"type.hidden"}
            }],"members":[],"relations":[]}}]
    })
}

fn authored(value: Value) -> AuthoredSemanticModelPack {
    serde_json::from_value(value).unwrap()
}

#[test]
fn hidden_ancestor_schema_boundary_and_round_trip() {
    let source = pack();
    let input = authored(source.clone());
    let compiled = compile_pack(&input, &CompilerOptions::default()).unwrap();
    assert_eq!(
        lowest_schema_version(&input, &CompilerOptions::default()).unwrap(),
        48
    );
    assert_eq!(
        super::producer::required_schema_version(SEMANTIC_MODEL_SCHEMA_VERSION, &input.shards),
        48
    );
    let decoded = decode_shard(
        &compiled.shards[0].descriptor,
        &compiled.shards[0].bytes,
        &DecodeLimits::default(),
    )
    .unwrap();
    let restored = artifact::authored_pack_from_compiled_shard(&decoded);
    assert_eq!(
        serde_json::to_value(&restored.shards[0].payload).unwrap()["types"][0]["jvm_hierarchy_only"],
        source["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"]
    );
    let mut old = source.clone();
    old["schema_version"] = json!(47);
    assert!(
        compile_pack(&authored(old), &CompilerOptions::default())
            .unwrap_err()
            .iter()
            .any(|d| d.code == "declaration.jvm_hierarchy_only_schema_version")
    );
    let mut legacy = source;
    legacy["schema_version"] = json!(47);
    legacy["shards"][0]["payload"]["types"][0]
        .as_object_mut()
        .unwrap()
        .remove("jvm_hierarchy_only");
    let old = authored(legacy);
    assert!(compile_pack(&old, &CompilerOptions::default()).is_ok());
    assert_eq!(
        super::producer::required_schema_version(SEMANTIC_MODEL_SCHEMA_VERSION, &old.shards),
        22
    );
}

#[test]
fn hidden_ancestor_rejects_non_jvm_and_invalid_identity() {
    let mut value = pack();
    value["language"] = json!("rust");
    let errors = compile_pack(&authored(value), &CompilerOptions::default()).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|d| d.code == "declaration.jvm_hierarchy_only_language")
    );
    let mut value = pack();
    value["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"]["module"] = json!("");
    let errors = compile_pack(&authored(value), &CompilerOptions::default()).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|d| d.code == "declaration.jvm_hierarchy_only_identity")
    );
}

#[test]
fn hidden_declarations_cannot_split_members_or_relations_across_shards() {
    let mut value = pack();
    let mut other = value["shards"][0].clone();
    other["id"] = json!("other");
    other["payload"]["types"] = json!([]);
    other["payload"]["members"] = json!([{
        "id":"member.hidden", "owner":"type.hidden", "name":"method",
        "member_kind":"method", "visibility":"private",
        "locator":{"kind":"artifact", "path":"example/Hidden.class", "symbol":"example.Hidden.method"}
    }]);
    other["payload"]["relations"] = json!([{
        "id":"relation.hidden", "relation_kind":"references",
        "from":"member.hidden", "to":"type.hidden"
    }]);
    value["shards"].as_array_mut().unwrap().push(other);
    let errors = compile_pack(&authored(value.clone()), &CompilerOptions::default()).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|d| d.code == "declaration.jvm_hidden_member_shard")
    );
    assert!(
        errors
            .iter()
            .any(|d| d.code == "declaration.jvm_hidden_relation_shard")
    );

    // Both declarations and their relation in one shard meet this boundary.
    let member = value["shards"][1]["payload"]["members"][0].clone();
    let relation = value["shards"][1]["payload"]["relations"][0].clone();
    value["shards"][0]["payload"]["members"] = json!([member]);
    value["shards"][0]["payload"]["relations"] = json!([relation]);
    value["shards"].as_array_mut().unwrap().pop();
    let errors = compile_pack(&authored(value), &CompilerOptions::default())
        .err()
        .unwrap_or_default();
    assert!(
        !errors
            .iter()
            .any(|d| d.code.starts_with("declaration.jvm_hidden_")),
        "{errors:?}"
    );
}

#[test]
fn hidden_member_cannot_own_another_member() {
    let mut value = pack();
    value["shards"][0]["payload"]["members"] = json!([
        {"id":"member.hidden", "owner":"type.hidden", "name":"method", "member_kind":"method", "visibility":"private", "locator":{"kind":"artifact", "path":"example/Hidden.class", "symbol":"example.Hidden.method"}},
        {"id":"member.nested", "owner":"member.hidden", "name":"nested", "member_kind":"method", "visibility":"private", "locator":{"kind":"artifact", "path":"example/Hidden.class", "symbol":"example.Hidden.nested"}}
    ]);
    let pack = authored(value);
    let diagnostics = super::validate::validate_hidden_declaration_shards(&pack.shards);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == "declaration.jvm_hidden_member_owner")
    );
}

#[test]
fn hidden_marker_declaration_must_match_type_id() {
    let mut value = pack();
    value["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"]["declaration"] =
        json!("type.other");
    let errors = compile_pack(&authored(value), &CompilerOptions::default()).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|d| d.code == "declaration.jvm_hierarchy_only_declaration")
    );
}

#[test]
fn visible_facts_cannot_embed_hidden_declared_ids_but_named_types_are_allowed() {
    let mut value = pack();
    let mut visible = value["shards"][0]["payload"]["types"][0].clone();
    visible["id"] = json!("type.visible");
    visible["name"] = json!("example.Visible");
    visible
        .as_object_mut()
        .unwrap()
        .remove("jvm_hierarchy_only");
    visible["alias_target"] = json!({"kind":"named", "name":"example.Hidden", "arguments":[]});
    value["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .push(visible);
    value["shards"][0]["payload"]["members"] = json!([{
        "id":"member.visible", "owner":"type.visible", "name":"method", "member_kind":"method", "visibility":"public",
        "locator":{"kind":"artifact", "path":"example/Visible.class", "symbol":"example.Visible.method"},
        "signature":{"parameters":[], "returns":{"kind":"named", "name":"example.Hidden", "arguments":[]}}
    }]);
    let valid = authored(value.clone());
    assert!(super::validate::validate_hidden_declaration_shards(&valid.shards).is_empty());
    value["shards"][0]["payload"]["types"][1]["alias_target"] = json!({"kind":"named", "name":"Container", "arguments":[{"kind":"declared", "id":"type.hidden"}]});
    value["shards"][0]["payload"]["members"][0]["signature"]["returns"] =
        json!({"kind":"declared", "id":"type.hidden"});
    let invalid = authored(value);
    let diagnostics = super::validate::validate_hidden_declaration_shards(&invalid.shards);
    assert_eq!(
        diagnostics
            .iter()
            .filter(|d| d.code == "declaration.jvm_hidden_type_reference")
            .count(),
        2
    );
}

#[test]
fn hidden_owner_member_can_return_its_private_declared_id() {
    let mut value = pack();
    value["shards"][0]["payload"]["members"] = json!([{
        "id":"member.hidden", "owner":"type.hidden", "name":"self", "member_kind":"method", "visibility":"public",
        "locator":{"kind":"artifact", "path":"example/Hidden.class", "symbol":"example.Hidden.self"},
        "signature":{"parameters":[], "returns":{"kind":"declared", "id":"type.hidden"}}
    }]);
    let pack = authored(value);
    assert!(super::validate::validate_hidden_declaration_shards(&pack.shards).is_empty());
}
