use super::*;

// Hard-won: #16935: presence checks must retain only requested native identities.
#[test]
fn selected_presence_does_not_copy_workspace_listing() {
    let root = brokk_bifrost_core::test_support::absolute_test_root("presence-test");
    let root = root.as_path();
    let mut files = (0..2048)
        .map(|n| ProjectFile::new(root, format!("other/{n}.txt")))
        .collect::<BTreeSet<_>>();
    files.insert(ProjectFile::new(root, "src/present.rs"));
    #[cfg(unix)]
    files.insert(ProjectFile::new(root, r"src\alias.rs"));
    let selected = ["src/present.rs", "src/missing.rs", "src/alias.rs"]
        .into_iter()
        .map(|path| {
            let path = WorkspaceRelativePath::new(path).unwrap();
            (ProjectFile::new(root, path.as_path()), path)
        })
        .collect();
    let present = selected_present_paths(&files, &selected, &CancellationToken::new());
    assert_eq!(
        present,
        HashSet::from([WorkspaceRelativePath::new("src/present.rs").unwrap()])
    );
}

// Hard-won: #16935: policies without selected-root gaps must not trigger a roster.
#[test]
fn selected_presence_roster_excludes_file_only_and_pure_file_set_policies() {
    let file_facts = r#"(policy :schema-version 1 :id "test.r10-file" :name "File" :message "File" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (configuration-facts :format properties))))"#;
    let pure = r#"(policy :schema-version 1 :id "test.r10-pure" :name "Pure" :message "Cycle" :severity warning :analysis (analysis :type assertion :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site"))) :asserts [(assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
    let code = r#"(policy :schema-version 1 :id "test.r10-code" :name "Code" :message "Code" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language rust (function)))))"#;
    let file_registry =
        crate::test_support::registry_with_policy("file.rqlp", file_facts, "file facts");
    let pure_registry =
        crate::test_support::registry_with_policy("pure.rqlp", pure, "pure file set");
    let code_registry = crate::test_support::registry_with_policy("code.rqlp", code, "code");
    let file_policy = file_registry.policies().next().unwrap();
    let pure_policy = pure_registry.policies().next().unwrap();
    let code_policy = code_registry.policies().next().unwrap();
    let selected = [WorkspaceRelativePath::new("missing.rs").unwrap()];
    let build = |policies: Vec<&LoadedPolicy>| {
        ResidentSelectionBatch::build(
            &selected,
            &brokk_bifrost_core::test_support::absolute_test_root("presence-test"),
            None,
            &[],
            None,
            &HashMap::new(),
            policies,
            &PolicyBudget::default(),
            &PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 19).unwrap()),
            None,
        )
        .unwrap()
    };
    let no_code = build(vec![file_policy, pure_policy]);
    assert!(no_code.unindexed_paths.is_empty());
    assert!(no_code.selected_present_rel_paths.is_none());
    let mixed = build(vec![file_policy, pure_policy, code_policy]);
    assert_eq!(mixed.unindexed_paths, selected);
}
