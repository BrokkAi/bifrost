use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#6522: receipt-only operand gaps survive cross-domain joins and cannot prove absence")]
fn cross_domain_joins_preserve_receipt_only_gaps() {
    use super::super::execution::{cross_domain_code_complete, with_cross_domain_receipts};
    use super::semantic_inventory_limits::{retention_query_state, run_retention_plan};
    use crate::query::{ConfigurationCodeMatch, ConfigurationCodeRelation};
    use brokk_bifrost_rql_api::structural::results::GapAttribution;
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("app.js", "function example() {}")
        .file("config.json", r#"{"enabled": true}"#)
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let mut state = retention_query_state(&workspace);
    let code_query = CodeQuery::from_sexp("(language javascript (function))").unwrap();
    let config_query =
        CodeQuery::from_sexp("(configuration-facts :format json :node-kind scalar)").unwrap();
    let mut code = run_retention_plan(&code_query, &mut state);
    let configuration = run_retention_plan(&config_query, &mut state);
    assert!(!code.rows.is_empty() && !configuration.rows.is_empty());
    code.gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
    assert!(!cross_domain_code_complete(&code, &[]));
    let mut diagnostics = Vec::new();
    let joined = with_cross_domain_receipts(code, configuration, |code, configuration| {
        execute_require_both(
            code,
            configuration,
            None,
            &mut state,
            Default::default(),
            &mut diagnostics,
        )
    });
    assert!(!joined.rows.is_empty());
    assert!(diagnostics.is_empty());
    assert_eq!(joined.gap_receipt, GapReceipt::Gap(GapAttribution::Unknown));

    let mut code = run_retention_plan(&code_query, &mut state);
    code.rows.clear();
    code.gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
    let configuration = run_retention_plan(&config_query, &mut state);
    let complete = cross_domain_code_complete(&code, &[]);
    let relation = ConfigurationCodeRelation {
        match_kind: ConfigurationCodeMatch::SameProject,
        absence: true,
    };
    let mut diagnostics = Vec::new();
    let joined = with_cross_domain_receipts(code, configuration, |code, configuration| {
        super::super::configuration_join::execute(
            &relation,
            complete,
            code,
            configuration,
            None,
            &mut state,
            Default::default(),
            &mut diagnostics,
        )
    });
    assert!(
        joined.rows.is_empty(),
        "receipt-only gap must not certify absence"
    );
    assert_eq!(joined.gap_receipt, GapReceipt::Gap(GapAttribution::Unknown));
}

#[test]
#[hardwon("0630cfd35600: property_name checked the starting value's section at every ancestor")]
fn nested_configuration_scalar_joins_its_enclosing_property_setter() {
    for configuration in [
        r#"{"class":"Foo","property":{"name":"port","value":8080}}"#,
        r#"{"class":"Foo","name":"outer","property":{"name":"port","value":8080}}"#,
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "Foo.java",
                "class Foo { public void setPort(int port) {} public void setOuter(int outer) {} }",
            )
            .file("config.json", configuration)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        for (absence, expected) in [(false, 1), (true, 0)] {
            let query = CodeQuery::from_sexp(&format!(
            r#"(correlate
              :relation (configuration-code :match scalar-member :absence {absence})
              :code (where "Foo.java" (enclosing-decl (method)))
              :configuration (where "config.json" (configuration-facts :format json :node-kind scalar :scalar-kind integer)))"#
        )).unwrap();
            let result = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            assert_eq!(result.results.len(), expected, "{}", result.render_text());
            for item in &result.results {
                let CodeQueryResultValue::CrossDomain { value } = &item.value else {
                    panic!("expected a configuration-code join");
                };
                let Some(results::CodeQueryResultRef::Declaration { fq_name, .. }) = &value.code
                else {
                    panic!("expected the joined setter declaration");
                };
                assert_eq!(fq_name, "Foo.setPort", "the nearest property name wins");
            }
        }
    }
}
