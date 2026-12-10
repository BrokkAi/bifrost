use super::*;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

// Hard-won: #16935: a cross-file step escaped the seed glob.
#[test]
fn fallback_selected_output_does_not_assume_seed_path_after_cross_file_steps() {
    let id = "test.r8-selected-gap";
    let source = format!(
        r#"(policy :schema-version 1 :id "{id}" :name "Cross file" :message "Reference" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (references-of (enclosing-decl (where "src/seed.py" (language python (function))))))))"#
    );
    let registry =
        crate::test_support::registry_with_policy("r8.rqlp", &source, "cross-file references");
    let policy = registry.policies().next().unwrap();
    let path = WorkspaceRelativePath::new("src/refused.py").unwrap();
    let active = BTreeSet::from([Language::Python]);
    let languages = HashMap::new();
    let all_paths = std::collections::HashSet::from([path.clone()]);
    let gaps = resident_selected_root_gaps(
        policy,
        [&path],
        &brokk_bifrost_core::test_support::absolute_test_root(""),
        &active,
        &languages,
        Some(&all_paths),
        true,
    );
    assert!(
        gaps.iter().any(|gap| gap
            .message
            .contains("selected-file coverage could not be established")),
        "{gaps:?}"
    );
    let restricted = resident_selected_root_gaps(
        policy,
        [&path],
        &brokk_bifrost_core::test_support::absolute_test_root(""),
        &active,
        &languages,
        Some(&all_paths),
        false,
    );
    assert!(
        restricted.is_empty(),
        "restricted behavior must remain unchanged: {restricted:?}"
    );
}

// Hard-won: #16935: a nonlocal capture invalidated a seed-path coverage proof.
#[test]
fn fallback_output_local_scopes_and_cross_file_captures() {
    let local = brokk_bifrost_rql_api::query::CodeQuery::from_sexp(
        r#"(where "src/seed.py" (language python (function)))"#,
    )
    .unwrap();
    let mut unknown = false;
    let leaves = selected_gap_leaf_domains(&local.plan, true, &mut unknown);
    assert!(!unknown && !leaves.is_empty());
    let crossing = brokk_bifrost_rql_api::query::CodeQuery::from_sexp(r#"(references-of (enclosing-decl (where "src/seed.py" (language python (function :capture "site")))))"#).unwrap();
    let mut unknown = false;
    selected_gap_leaf_domains(&crossing.plan, true, &mut unknown);
    assert!(
        unknown,
        "cross-file step must not certify a capture's output path"
    );
}

// Hard-won: #16935: a parent step invalidated a branch-local coverage proof.
#[test]
fn fallback_output_checks_parent_suffix_and_rust_binding_use_proof() {
    for source in [
        r#"(references-of (enclosing-decl (union (where "src/a.py" (language python (function))) (where "src/b.py" (language python (function))))))"#,
        "(binding-uses (language rust (bindings)))",
    ] {
        let query = brokk_bifrost_rql_api::query::CodeQuery::from_sexp(source).unwrap();
        let mut unknown = false;
        selected_gap_leaf_domains(&query.plan, true, &mut unknown);
        assert!(unknown, "uncertified output path for {source}");
    }
}
