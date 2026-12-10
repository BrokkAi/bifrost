use super::*;
use serde_json::json;

#[test]
fn quarantine_removes_transitive_dangling_member_and_keeps_unrelated_fact() {
    let value = json!({
        "schema_version": 48, "pack_id":"test.quarantine", "version":"1.0.0",
        "producer":{"name":"test","version":"1.0.0"},
        "language":"java", "ecosystem":"maven", "compatibility":{"toolchains":[]},
        "provenance":{"source":"test-only"}, "license":"MIT", "completeness":"partial",
        "safety":{"generated_code_only":false,"review_required":false},
        "shards":[{"id":"types", "activation":[{"package":{"name":"test","version":"=1.0.0"}}],
            "payload":{"kind":"declaration_facts","types":[
                {"id":"type.bad", "name":"p.Bad", "type_kind":"class", "visibility":"private", "locator":{"kind":"artifact","path":"p/Bad.class","symbol":"p.Bad"}, "jvm_hierarchy_only":{"module":null,"package":"p","enclosing":[],"declaration":"type.bad"}},
                {"id":"type.hidden", "name":"p.Hidden", "type_kind":"class", "visibility":"private", "locator":{"kind":"artifact","path":"p/Hidden.class","symbol":"p.Hidden"}, "jvm_hierarchy_only":{"module":null,"package":"p","enclosing":[],"declaration":"type.hidden"}},
                {"id":"type.good", "name":"p.Good", "type_kind":"class", "visibility":"public", "locator":{"kind":"artifact","path":"p/Good.class","symbol":"p.Good"}}
            ],"members":[
                {"id":"member.hidden", "owner":"type.hidden", "name":"make", "member_kind":"method", "visibility":"public", "locator":{"kind":"artifact","path":"p/Hidden.class","symbol":"p.Hidden.make"}, "signature":{"returns":{"kind":"declared","id":"type.bad"}}},
                {"id":"member.good", "owner":"type.good", "name":"ok", "member_kind":"method", "visibility":"public", "locator":{"kind":"artifact","path":"p/Good.class","symbol":"p.Good.ok"}}
            ],"relations":[]}}]
    });
    let mut pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
    quarantine_dangling_java_facts(
        &mut [&mut pack],
        &HashSet::from_iter(["type.bad".to_owned()]),
    );
    let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload else {
        unreachable!()
    };
    assert!(types.iter().any(|fact| fact.id == "type.hidden"));
    assert!(types.iter().any(|fact| fact.id == "type.good"));
    assert!(!types.iter().any(|fact| fact.id == "type.bad"));
    assert!(!members.iter().any(|fact| fact.id == "member.hidden"));
    assert!(members.iter().any(|fact| fact.id == "member.good"));
    let compiled = brokk_bifrost_semantic_model::analyzer::semantic_model::compile_pack(
        &pack,
        &brokk_bifrost_semantic_model::analyzer::semantic_model::CompilerOptions::default(),
    )
    .unwrap();
    brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::validate_pack(
        &compiled,
        &brokk_bifrost_semantic_model::analyzer::semantic_model::DecodeLimits::default(),
    )
    .unwrap();
}
