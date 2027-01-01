#[cfg(test)]
mod tests {

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::CLOSURE_SCOPE_MOUNTS;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::DETACHED_SCOPE_CRATES;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECT_IMPORTED_MACRO_DEFINITION;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::explain_pin;

    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned_queries;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::types::Value;

    #[test]
    #[hardwon("#15084: Rust local glob refusal depended on the order of library and binary routes")]
    fn rust_local_glob_inventory_failure_wins_across_targets() {
        use brokk_bifrost_analysis::analyzer::store::{
            ConcreteAnalyzerStore, fill_selected_rust_units,
            planner_statistics::pinned_plans::prepare_pin_context,
        };
        use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence, RustGlobNamespace};

        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='glob_routes'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "mod shared; mod exports { #[cfg(custom_build_flag)] pub struct str; }",
            )
            .file(
                "src/main.rs",
                r#"mod shared; mod exports { include!(concat!(env!("OUT_DIR"), "/generated.rs")); } fn main() {}"#,
            )
            .file("src/bin/present.rs", r#"#[path="../shared.rs"] mod shared; mod exports { pub struct str; } fn main() {}"#)
            .file("src/bin/conditional.rs", r#"#[path="../shared.rs"] mod shared; mod exports { #[cfg(custom_build_flag)] pub struct str; } fn main() {}"#)
            .file("src/shared.rs", "use crate::exports::*;")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        fill_selected_rust_units(&conn).unwrap();
        let owners: usize = conn
            .query_row(
                "SELECT count(DISTINCT owner.unit_key)
             FROM temp.selected_rust_unit_summaries owner
             JOIN resolution_unit_summary_members member USING(summary_id)
             WHERE member.rel_path='src/shared.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(owners, 4);

        let outcomes = [false, true].map(|reverse| {
            conn.pragma_update(None, "reverse_unordered_selects", reverse)
                .unwrap();
            ConcreteAnalyzerStore::rust_local_glob_name_absence(
                &conn,
                "src/shared.rs",
                0,
                &["crate".into(), "exports".into()],
                RustGlobNamespace::Type,
                "str",
            )
            .unwrap()
        });
        assert_eq!(
            outcomes,
            [RustGlobNameAbsence::ExternalGlobInventoryUnavailable; 2]
        );

        // The other target still has an open inventory, but a stale foreign
        // blocker must win in both SQLite visitation orders.
        let _fixture =
            brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(&conn);
        assert_eq!(
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers(
             summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
             evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
             evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
             SELECT o.summary_id,o.owner_handle,'type','','OpenBoundary','workspace_local',
              zeroblob(32),'crate','import',999,'foreign','OpenBoundary','','type',1
             FROM rust_resolution_unit_summary_binding_owners o
             JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
             WHERE c.target_kind='lib' AND o.module_path='crate::exports' AND o.kind='module'",
                [],
            )
            .unwrap(),
            1
        );
        let evidence = [false, true].map(|reverse| {
            conn.pragma_update(None, "reverse_unordered_selects", reverse)
                .unwrap();
            ConcreteAnalyzerStore::rust_local_glob_name_absence_with_evidence(
                &conn,
                "src/shared.rs",
                0,
                &["crate".into(), "exports".into()],
                RustGlobNamespace::Type,
                "str",
            )
            .unwrap()
        });
        for answer in &evidence {
            assert_eq!(answer.answer, RustGlobNameAbsence::Incomplete);
            assert!(answer.stale_foreign_blockers);
            assert!(!answer.stale_mismatches.is_empty());
        }
        assert_eq!(
            evidence[0].consulted_unit_keys,
            evidence[1].consulted_unit_keys
        );
        assert_eq!(evidence[0].stale_mismatches, evidence[1].stale_mismatches);
    }

    #[test]
    #[hardwon(
        "#14160: a routed cfg blocker needs the originating inventory decision across local globs"
    )]
    fn rust_cfg_glob_one_hop() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = cfg_glob_project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        check_cfg_definitions(
            &project,
            &workspace,
            &[
                ("one", "maybe", Incomplete),
                ("one", "hidden", NoDefinition),
                ("private", "maybe", NoDefinition),
                ("one", "Maybe", NoDefinition),
                ("private_hop", "maybe", NoDefinition),
                ("shadow", "maybe", Resolved),
                ("one", "always", Resolved),
            ],
        );
        let (legacy, selected): (u32, u32) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .conn
            .execute(|conn| {
                conn.query_row(
                    "SELECT SUM(gap.gap_kind<>'conditional_binding'), COUNT(*)
                     FROM rust_resolution_unit_summary_gaps gap
                     JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                     WHERE context.crate_name='provider' AND context.target_kind='lib'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap();
        eprintln!(
            "provider summary gap rows: {legacy} legacy, {selected} with conditional bindings"
        );
    }

    #[test]
    #[hardwon(
        "#15024: a local glob re-export over a cfg-unknown item reported a complete NoDefinition"
    )]
    fn rust_cfg_glob_two_hops() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = cfg_glob_project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        check_cfg_definitions(
            &project,
            &workspace,
            &[
                ("two", "maybe", Incomplete),
                ("cycle_b", "maybe", Incomplete),
            ],
        );
    }

    #[test]
    #[hardwon("#15024: losing a routed conditional gap's evidence must not prove absence")]
    fn rust_cfg_glob_missing_evidence_stays_incomplete() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        use brokk_bifrost_store::analyzer::store::sealed_families::Fixture;
        let project = cfg_glob_project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        check_cfg_definitions_after_prepare(
            &project,
            &workspace,
            &[("one", "maybe", DefinitionLookupStatus::Incomplete)],
            |_| {
                let changed = store
                    .conn
                    .execute(|conn| {
                        let _fixture = Fixture::new(conn);
                        conn.execute(
                            "UPDATE rust_resolution_unit_summary_gaps
                     SET detail=jsonb_remove(detail,'$.evidence[0]')
                     WHERE gap_kind='conditional_binding' AND subject='crate::one::maybe'",
                            [],
                        )
                    })
                    .unwrap();
                assert_eq!(changed, 1);
            },
        );
        let remaining: u32 = store
            .conn
            .execute(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM rust_resolution_unit_summary_gaps
                 WHERE gap_kind='conditional_binding' AND subject='crate::one::maybe'
                   AND json_array_length(detail,'$.evidence')=0",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(remaining, 1);
    }

    #[test]
    #[hardwon(
        "#15036: a direct reference to a cfg-unknown dependency item reported a complete NoDefinition"
    )]
    fn rust_cfg_direct_dependency_item() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = cfg_definition_project(
            r"
            pub mod upstream {
                #[cfg(unknown_flag)]
                pub fn maybe() {}
                #[cfg(unknown_flag)]
                fn hidden() {}
                #[cfg(unknown_flag)]
                pub struct known { field: u8 }
                pub fn known() {}
            }
        ",
        );
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        check_cfg_definitions(
            &project,
            &workspace,
            &[
                ("upstream", "maybe", Incomplete),
                ("upstream", "hidden", NoDefinition),
                ("upstream", "known", Resolved),
            ],
        );
    }

    fn cfg_glob_project() -> BuiltInlineTestProject {
        cfg_definition_project(
            r"
                pub mod upstream {
                    #[cfg(unknown_flag)]
                    pub fn maybe() {}
                    #[cfg(unknown_flag)]
                    fn hidden() {}
                    #[cfg(unknown_flag)]
                    pub struct Maybe(u8);
                    pub fn always() {}
                }
                pub mod one { pub use crate::upstream::*; }
                pub mod two { pub use crate::one::*; }
                pub mod cycle_a {
                    pub use crate::upstream::*;
                    pub use crate::cycle_b::*;
                }
                pub mod cycle_b { pub use crate::cycle_a::*; }
                pub mod private {
                    use crate::upstream::*;
                    pub mod child { pub use super::*; }
                }
                pub mod private_hop { pub use crate::private::child::*; }
                pub mod shadow {
                    pub use crate::upstream::*;
                    pub fn maybe() {}
                }
            ",
        )
    }

    fn cfg_definition_project(provider: &str) -> BuiltInlineTestProject {
        InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['provider','app']\nresolver='2'\n")
            .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
            .file("provider/src/lib.rs", provider)
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build()
    }

    fn check_cfg_definitions(
        project: &BuiltInlineTestProject,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        cases: &[(
            &str,
            &str,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
        )],
    ) {
        check_cfg_definitions_after_prepare(project, workspace, cases, |_| {});
    }

    fn check_cfg_definitions_after_prepare(
        project: &BuiltInlineTestProject,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        cases: &[(
            &str,
            &str,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
        )],
        after_prepare: impl FnOnce(&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer),
    ) {
        use brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        let file = project.file("app/src/lib.rs");
        let mut source = String::from("pub fn probe() {\n");
        let requests = cases
            .iter()
            .map(|&(module, name, _)| {
                source.push_str(&format!("    provider::{module}::{name}"));
                let end = source.len();
                source.push_str("();\n");
                DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(end - name.len()),
                    end_byte: Some(end),
                }
            })
            .collect();
        source.push('}');
        file.write(&source).unwrap();
        let analyzer = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        after_prepare(&analyzer);
        let results = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            requests,
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert_eq!(results.len(), cases.len());
        for ((answer, _), (module, name, status)) in results.iter().zip(cases) {
            assert_eq!(&answer.status, status, "{module}::{name} {answer:?}");
            let completion = &answer.incomplete_evidence.as_ref().unwrap().completion;
            if *status == DefinitionLookupStatus::Incomplete {
                assert!(
                    matches!(completion, ResolutionCompletion::Incomplete(reasons)
                    if reasons.iter().next().is_some()),
                    "{module}::{name} {answer:?}"
                );
            } else {
                assert_eq!(
                    completion,
                    &ResolutionCompletion::Complete,
                    "{module}::{name} {answer:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#15082: a cross-crate glob re-export over a cfg-unknown item reported a complete NoDefinition"
    )]
    fn rust_cfg_cross_crate_glob_reexport() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['provider','facade','reexport','app']\nresolver='2'\n",
            )
            .file(
                "provider/Cargo.toml",
                "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "provider/src/lib.rs",
                r"
                pub mod upstream {
                    #[cfg(unknown_flag)]
                    pub fn maybe() {}
                    #[cfg(unknown_flag)]
                    fn hidden() {}
                    #[cfg(unknown_flag)]
                    pub struct Maybe(u8);
                    pub fn always() {}
                }
                pub mod direct_pub {
                    pub use crate::upstream::*;
                }
                pub mod other {
                    pub fn maybe() {}
                }
                ",
            )
            .file(
                "facade/Cargo.toml",
                "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n",
            )
            .file(
                "facade/src/lib.rs",
                r"
                pub use provider::upstream::*;
                pub use provider::upstream as reexported_mod;
                pub mod from_glob {
                    pub use provider::direct_pub::*;
                }
                pub mod relayed {
                    pub use crate::*;
                }
                pub mod priv_glob {
                    use provider::upstream::*;
                }
                pub mod shadow_decl {
                    pub use provider::upstream::*;
                    pub fn maybe() {}
                }
                pub mod shadow_pub_import {
                    pub use provider::upstream::*;
                    pub use provider::other::maybe;
                }
                pub mod shadow_priv_import {
                    pub use provider::upstream::*;
                    use provider::other::maybe;
                }
                pub mod shadow_cfg_import {
                    pub use provider::upstream::*;
                    #[cfg(unknown_flag)]
                    pub use provider::other::maybe;
                }
                ",
            )
            .file(
                "reexport/Cargo.toml",
                "[package]\nname='reexport'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n",
            )
            .file(
                "reexport/src/lib.rs",
                r"
                pub use facade::*;
                pub mod trans {
                    pub use facade::reexported_mod::*;
                }
                ",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\nreexport={path='../reexport'}\n",
            )
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let _ = check_cfg_paths(
            &project,
            &workspace,
            "app/src/lib.rs",
            &[
                ("facade::maybe", Incomplete),
                ("facade::hidden", NoDefinition),
                ("facade::Maybe", NoDefinition),
                ("facade::always", Resolved),
                ("facade::from_glob::maybe", Incomplete),
                ("facade::relayed::maybe", Incomplete),
                ("facade::priv_glob::maybe", NoDefinition),
                ("facade::shadow_decl::maybe", Resolved),
                ("facade::shadow_pub_import::maybe", Resolved),
                ("facade::shadow_priv_import::maybe", NoDefinition),
                ("facade::shadow_cfg_import::maybe", Incomplete),
                ("reexport::maybe", Incomplete),
                ("reexport::always", Resolved),
                ("reexport::trans::maybe", Incomplete),
            ],
        );
    }

    #[test]
    #[hardwon(
        "#14643: a renamed re-export through a glob facade over a cfg-unknown item reported a complete absence"
    )]
    fn rust_cfg_unknown_item_stays_open_through_a_renamed_glob_facade() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let member = |name: &str, dependency: &str| {
            format!(
                "[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{dependency}\n"
            )
        };
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['provider','facade','client','app']\nresolver='2'\n",
            )
            .file("provider/Cargo.toml", member("provider", ""))
            .file(
                "provider/src/lib.rs",
                r"
                pub mod open {
                    #[cfg(unknown_flag)]
                    pub fn item() {}
                }
                pub mod closed {
                    pub fn other() {}
                }
                pub mod plain {
                    pub fn item() {}
                }
                ",
            )
            .file(
                "facade/Cargo.toml",
                member("facade", "provider={path='../provider'}"),
            )
            .file(
                "facade/src/lib.rs",
                r"
                pub mod public_open { pub use provider::open::*; }
                pub mod private_open { use provider::open::*; }
                pub mod public_closed { pub use provider::closed::*; }
                pub mod private_closed { use provider::closed::*; }
                pub mod public_plain { pub use provider::plain::*; }
                pub mod shadowed {
                    pub use provider::open::*;
                    pub fn item() {}
                }
                ",
            )
            .file(
                "client/Cargo.toml",
                member("client", "facade={path='../facade'}"),
            )
            .file(
                "client/src/lib.rs",
                r"
                pub use facade::public_open::item as public_open;
                pub use facade::private_open::item as private_open;
                pub use facade::public_closed::item as public_closed;
                pub use facade::private_closed::item as private_closed;
                pub use facade::public_plain::item as public_plain;
                pub use facade::shadowed::item as shadowed;
                ",
            )
            .file("app/Cargo.toml", member("app", "client={path='../client'}"))
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let mut workspace = check_cfg_paths(
            &project,
            &workspace,
            "app/src/lib.rs",
            &[
                ("client::public_open", Incomplete),
                // No other crate can reach a name through a private glob.
                ("client::private_open", NoDefinition),
                ("client::public_closed", NoDefinition),
                ("client::private_closed", NoDefinition),
                ("client::public_plain", Resolved),
                ("client::shadowed", Resolved),
            ],
        );

        // The facade's published row alone decides the client's alias when the
        // client is derived again. Only an intact row whose every witness is
        // restricted, or belongs to another namespace, closes the name.
        let client = project.file("client/src/lib.rs");
        let client_source = std::fs::read_to_string(client.abs_path()).unwrap();
        for (round, (module, detail, status)) in [
            (
                "private_open",
                "jsonb_set(detail,'$.evidence[0].access_domain','bogus')",
                Incomplete,
            ),
            (
                "private_open",
                "jsonb_set(detail,'$.evidence[0].access_domain','crate::unrelated')",
                Incomplete,
            ),
            (
                "private_open",
                "jsonb_set(detail,'$.evidence[0].access_domain','crate::')",
                Incomplete,
            ),
            (
                "private_open",
                "jsonb_set(detail,'$.evidence[0].access_domain',123)",
                Incomplete,
            ),
            (
                "private_open",
                "jsonb_remove(detail,'$.evidence[0].access_domain')",
                Incomplete,
            ),
            ("private_open", "jsonb('{}')", Incomplete),
            (
                "private_open",
                r#"jsonb('{"evidence_count":1,"evidence":[]}')"#,
                Incomplete,
            ),
            (
                "private_open",
                r#"jsonb('{"evidence_count":1,"evidence":[null]}')"#,
                Incomplete,
            ),
            (
                "private_open",
                r#"jsonb('{"evidence_count":2,"evidence":[{"reason":"UnknownActivation","namespace":"value","access_domain":"crate"}]}')"#,
                Incomplete,
            ),
            (
                "private_open",
                r#"jsonb('{"evidence_count":1,"evidence":[{"reason":"UnknownActivation","namespace":"bogus","access_domain":null}]}')"#,
                Incomplete,
            ),
            // A glob over damaged evidence publishes these three fields only.
            (
                "private_open",
                r#"jsonb('{"evidence_count":1,"evidence":[{"reason":"UnknownActivation","namespace":"value","access_domain":"crate"}]}')"#,
                NoDefinition,
            ),
            (
                "public_open",
                r#"jsonb('{"evidence_count":1,"evidence":[{"reason":"UnknownActivation","namespace":"value","access_domain":null}]}')"#,
                Incomplete,
            ),
            (
                "public_open",
                r#"jsonb('{"evidence_count":1,"evidence":[{"reason":"UnknownActivation","namespace":"type","access_domain":null}]}')"#,
                NoDefinition,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let changed = store
                .conn
                .execute(move |conn| {
                    let _fixture =
                        brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
                    conn.execute(
                        &format!(
                            "UPDATE rust_resolution_unit_summary_gaps SET detail={detail}
                             WHERE gap_kind='conditional_binding'
                              AND subject='crate::{module}::item'"
                        ),
                        [],
                    )
                })
                .unwrap();
            assert_eq!(changed, 1, "{module}: {detail}");
            client
                .write(format!("{client_source}pub fn round_{round}() {{}}\n"))
                .unwrap();
            workspace = workspace.update(&std::collections::BTreeSet::from([client.clone()]));
            super::super::ensure_test_analyzer_resolution(workspace.analyzer());
            eprintln!("{module}: {detail}");
            workspace = check_cfg_paths(
                &project,
                &workspace,
                "app/src/lib.rs",
                &[(&format!("client::{module}"), status)],
            );
        }

        // Deciding the flag in the provider must reach the client's alias
        // through the facade on a warm store.
        let provider = project.file("provider/src/lib.rs");
        provider
            .write("pub mod open { pub fn item() {} }\npub mod closed { #[cfg(unknown_flag)] pub fn item() {} }\npub mod plain {}\n")
            .unwrap();
        let workspace = workspace.update(&std::collections::BTreeSet::from([provider]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let _ = check_cfg_paths(
            &project,
            &workspace,
            "app/src/lib.rs",
            &[
                ("client::public_open", Resolved),
                ("client::public_closed", Incomplete),
                ("client::private_closed", NoDefinition),
                ("client::public_plain", NoDefinition),
            ],
        );
    }

    #[test]
    #[hardwon(
        "#15082: relative pub(in ...) visibility restrictions on cfg-unknown items and globs were treated as public"
    )]
    fn rust_cfg_relative_visibility_restrictions() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['provider','app']\nresolver='2'\n")
            .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
            .file(
                "provider/src/lib.rs",
                r#"
                pub mod outer {
                    pub mod inner {
                        pub mod deep {
                            #[cfg(unknown_flag)]
                            pub(in super::super) fn to_outer() {}
                            #[cfg(unknown_flag)]
                            pub(in self) fn to_self() {}
                            #[cfg(unknown_flag)]
                            pub fn pub_leaf() {}
                            include!("included.rs");
                        }
                        pub(in super) use self::deep::*;
                    }
                    pub mod sibling {
                        pub fn check() {}
                    }
                }
                pub mod outside {
                    pub fn check() {}
                }
                "#,
            )
            .file(
                "provider/src/included.rs",
                "#[cfg(unknown_flag)]\npub(in super::super) fn included_to_outer() {}\n",
            )
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        // Verify exact conditional_binding access_domain rows before any same-crate probe.
        {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let mut rows: Vec<(String, Option<String>)> = store
                .conn
                .execute(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT subject, detail->>'$.evidence[0].access_domain'
                         FROM rust_resolution_unit_summary_gaps
                         WHERE gap_kind='conditional_binding'
                         ORDER BY subject",
                    )?;
                    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap();
            rows.sort();
            assert_eq!(
                rows,
                vec![
                    (
                        "crate::outer::inner::deep::included_to_outer".to_owned(),
                        Some("crate::outer".to_owned()),
                    ),
                    ("crate::outer::inner::deep::pub_leaf".to_owned(), None),
                    (
                        "crate::outer::inner::deep::to_outer".to_owned(),
                        Some("crate::outer".to_owned()),
                    ),
                    (
                        "crate::outer::inner::deep::to_self".to_owned(),
                        Some("crate::outer::inner::deep".to_owned()),
                    ),
                    (
                        "crate::outer::inner::included_to_outer".to_owned(),
                        Some("crate::outer".to_owned()),
                    ),
                    (
                        "crate::outer::inner::pub_leaf".to_owned(),
                        Some("crate::outer".to_owned()),
                    ),
                    (
                        "crate::outer::inner::to_outer".to_owned(),
                        Some("crate::outer".to_owned()),
                    ),
                ]
            );
        }
        // Verify PUBLISHED_OPEN_INVENTORY access_domain filtering across same-crate
        // requesters (`deep`, `sibling`, `outside`) and external crate `app`.
        {
            use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::{
                PUBLISHED_OPEN_INVENTORY, SELECTED_MODULE_PLACEMENTS_FILL_SQL,
            };
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
            brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
                &conn,
            );
            brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(
                &conn,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO selected_workspace_revisions
                 SELECT workspace_id,lang,generation,revision
                 FROM workspace_heads WHERE lang='rust'",
                [],
            )
            .unwrap();
            brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            conn.execute(
                "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path)
                 SELECT row_number() OVER(),blob_id,'rust','rust',rel_path
                 FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))",
                [],
            )
            .unwrap();
            conn.execute_batch(SELECTED_MODULE_PLACEMENTS_FILL_SQL)
                .unwrap();
            let summary_of = |crate_name: &str| {
                conn.query_row(
                    "SELECT unit.summary_id
                     FROM selected_rust_unit_summaries unit
                     JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                     WHERE context.crate_name=?1",
                    [crate_name],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
            };
            let provider_summary = summary_of("provider");
            let app_summary = summary_of("app");
            let query_count = |module: &str, name: &str, req_summary: i64, req_mod: &str| {
                conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                    .unwrap()
                    .query_map(
                        rusqlite::params![
                            provider_summary,
                            module,
                            "value",
                            name,
                            req_summary,
                            req_mod
                        ],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
                    .len()
            };
            // `deep` sees `to_self`, `to_outer`, `pub_leaf`
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_self",
                    provider_summary,
                    "crate::outer::inner::deep"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_outer",
                    provider_summary,
                    "crate::outer::inner::deep"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "pub_leaf",
                    provider_summary,
                    "crate::outer::inner::deep"
                ),
                1
            );
            // `sibling` (inside `outer`) sees `to_outer`, `included_to_outer`, and `inner::*` globs, NOT `to_self`
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_self",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_outer",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "included_to_outer",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "to_outer",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "included_to_outer",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                1
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "pub_leaf",
                    provider_summary,
                    "crate::outer::sibling"
                ),
                1
            );
            // `outside` (outside `outer`) sees ONLY `deep::pub_leaf`
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_self",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_outer",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "included_to_outer",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "to_outer",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "included_to_outer",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "pub_leaf",
                    provider_summary,
                    "crate::outside"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "pub_leaf",
                    provider_summary,
                    "crate::outside"
                ),
                1
            );
            // External crate `app` sees ONLY `deep::pub_leaf`
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "to_outer",
                    app_summary,
                    "crate"
                ),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "included_to_outer",
                    app_summary,
                    "crate"
                ),
                0
            );
            assert_eq!(
                query_count("crate::outer::inner::deep", "to_self", app_summary, "crate"),
                0
            );
            assert_eq!(
                query_count("crate::outer::inner", "to_outer", app_summary, "crate"),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner",
                    "included_to_outer",
                    app_summary,
                    "crate"
                ),
                0
            );
            assert_eq!(
                query_count("crate::outer::inner", "pub_leaf", app_summary, "crate"),
                0
            );
            assert_eq!(
                query_count(
                    "crate::outer::inner::deep",
                    "pub_leaf",
                    app_summary,
                    "crate"
                ),
                1
            );
        }
        // External crate end-to-end get_definition must see none of the restricted items or restricted globs.
        let workspace = check_cfg_paths(
            &project,
            &workspace,
            "app/src/lib.rs",
            &[
                ("provider::outer::inner::deep::to_outer", NoDefinition),
                (
                    "provider::outer::inner::deep::included_to_outer",
                    NoDefinition,
                ),
                ("provider::outer::inner::deep::to_self", NoDefinition),
                ("provider::outer::inner::to_outer", NoDefinition),
                ("provider::outer::inner::included_to_outer", NoDefinition),
                ("provider::outer::inner::pub_leaf", NoDefinition),
                ("provider::outer::inner::deep::pub_leaf", Incomplete),
            ],
        );
        // Same-crate caller inside `outer` sees `pub(in super::super)` and `pub(in super)` globs end-to-end.
        let provider_file = project.file("provider/src/lib.rs");
        let original = std::fs::read_to_string(provider_file.abs_path()).unwrap();
        let probe_cases = [
            ("crate::outer::inner::deep::to_outer", Incomplete),
            ("crate::outer::inner::to_outer", Incomplete),
            ("crate::outer::inner::pub_leaf", Incomplete),
        ];
        let mut sibling_src = original;
        let mut probe_body = String::from("pub fn check() {\n");
        let mut spans = Vec::new();
        let marker = "pub fn check() {}";
        let base_offset = sibling_src.find(marker).expect("sibling check");
        for &(path, _) in &probe_cases {
            let name = path.rsplit("::").next().unwrap();
            probe_body.push_str(&format!("    {path}"));
            let end = base_offset + probe_body.len();
            probe_body.push_str("();\n");
            spans.push((end - name.len(), end));
        }
        probe_body.push('}');
        sibling_src.replace_range(base_offset..base_offset + marker.len(), &probe_body);
        provider_file.write(&sibling_src).unwrap();
        let workspace =
            workspace.update(&std::collections::BTreeSet::from([provider_file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        check_cfg_spans(
            &workspace,
            provider_file,
            sibling_src,
            &probe_cases
                .iter()
                .zip(spans)
                .map(|(&(path, status), (start, end))| (path, start, end, status))
                .collect::<Vec<_>>(),
        );
    }

    #[test]
    #[hardwon(
        "#15082: damaged access_domain values on conditional_binding rows silently failed open"
    )]
    fn rust_cfg_damaged_access_domain_fails_closed() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete;
        use brokk_bifrost_store::analyzer::store::sealed_families::Fixture;
        for (label, sql_expr) in [
            ("empty string", "''"),
            ("non-crate text", "'bogus'"),
            ("unrelated module", "'crate::unrelated'"),
            ("trailing separator", "'crate::'"),
            ("integer value", "123"),
        ] {
            let project = cfg_glob_project();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            check_cfg_definitions_after_prepare(
                &project,
                &workspace,
                &[("one", "maybe", Incomplete)],
                |_| {
                    let changed = store
                        .conn
                        .execute(move |conn| {
                            let _fixture = Fixture::new(conn);
                            conn.execute(
                                &format!(
                                    "UPDATE rust_resolution_unit_summary_gaps
                             SET detail=jsonb_set(detail,'$.evidence[0].access_domain',{sql_expr})
                             WHERE gap_kind='conditional_binding' AND subject='crate::one::maybe'"
                                ),
                                [],
                            )
                        })
                        .unwrap();
                    assert_eq!(changed, 1, "{label}");
                },
            );
        }
        // Removed access_domain key must also fail closed.
        let project = cfg_glob_project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        check_cfg_definitions_after_prepare(
            &project,
            &workspace,
            &[("one", "maybe", Incomplete)],
            |_| {
                let changed = store
                    .conn
                    .execute(|conn| {
                        let _fixture = Fixture::new(conn);
                        conn.execute(
                            "UPDATE rust_resolution_unit_summary_gaps
                     SET detail=jsonb_remove(detail,'$.evidence[0].access_domain')
                     WHERE gap_kind='conditional_binding' AND subject='crate::one::maybe'",
                            [],
                        )
                    })
                    .unwrap();
                assert_eq!(changed, 1, "removed access_domain");
            },
        );
    }

    #[test]
    #[hardwon(
        "#14762: a conditional witness in one namespace must not suppress another namespace's unknown activation"
    )]
    fn rust_cfg_namespace_dedup_preserves_unmatched_unknown_activation() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::{
            PUBLISHED_OPEN_INVENTORY, SELECTED_MODULE_PLACEMENTS_FILL_SQL,
        };
        use brokk_bifrost_store::analyzer::store::sealed_families::Fixture;
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['provider','facade','reexport','app']\nresolver='2'\n",
            )
            .file(
                "provider/Cargo.toml",
                "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "provider/src/lib.rs",
                r"
                pub mod upstream {
                    #[cfg(unknown_flag)]
                    pub fn maybe() {}
                }
                pub mod foo {
                    #[cfg(unknown_flag)]
                    pub fn nested() {}
                }
                #[cfg(unknown_flag)]
                pub fn foo() {}
                ",
            )
            .file(
                "facade/Cargo.toml",
                "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n",
            )
            .file(
                "facade/src/lib.rs",
                r"
                pub use provider::upstream::*;
                pub mod priv_wrap {
                    use provider::upstream::*;
                }
                pub mod foo {
                    pub use provider::foo::*;
                }
                pub mod unavail_shadow {
                    pub use provider::upstream::*;
                    fn shadowed_priv() {}
                }
                #[cfg(unknown_flag)]
                pub fn foo() {}
                ",
            )
            .file(
                "reexport/Cargo.toml",
                "[package]\nname='reexport'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n",
            )
            .file(
                "reexport/src/lib.rs",
                "pub use facade::*;\npub mod from_priv { pub use facade::priv_wrap::*; }\npub mod from_foo { pub use facade::foo::*; }\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nreexport={path='../reexport'}\n",
            )
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision
             FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute(
            "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path)
             SELECT row_number() OVER(),blob_id,'rust','rust',rel_path
             FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))",
            [],
        )
        .unwrap();
        conn.execute_batch(SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .unwrap();
        let unit_sum = |name: &str| -> i64 {
            conn.query_row("SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1", [name], |row| row.get(0)).unwrap()
        };
        let facade_sum = unit_sum("facade");
        let app_sum = unit_sum("app");
        let query_inv =
            |owner: i64, module: &str, ns: &str, name: &str, req: i64, req_mod: &str| {
                conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                    .unwrap()
                    .query_map(
                        rusqlite::params![owner, module, ns, name, req, req_mod],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
            };

        let _fixture = Fixture::new(&conn);
        // 3. #14762 namespace-aware dedup: a 'type' conditional_binding witness must NOT
        //    suppress a legacy 'macro' unknown_activation row for the same origin producer.
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1",
            [facade_sum],
        )
        .unwrap();
        let (facade_member_ordinal, facade_blob): (i64, i64) = conn
            .query_row(
                "SELECT member_ordinal, blob_id FROM resolution_unit_summary_members WHERE summary_id=?1 LIMIT 1",
                [facade_sum],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject, detail)
             VALUES
             (?1, 'conditional_binding', 'crate::ns_probe', jsonb_object('evidence_count', 1, 'evidence', json_array(json_object(
               'subject_level', 'binding', 'reason', 'UnknownActivation', 'namespace', 'type',
               'access_domain', NULL, 'cfg_condition', 'atom f', 'origin_module', 'crate',
               'rel_path', 'facade/src/lib.rs', 'member_blob', ?2, 'import_ordinal', 999
             )))),
             (?1, 'unknown_activation', 'crate::ns_probe', jsonb_object('evidence', json_array(
               json_object('subject_level', 'binding', 'namespace', 'type', 'member_blob', ?2, 'import_ordinal', 999, 'cfg_condition', 'atom f'),
               json_object('subject_level', 'binding', 'namespace', 'macro', 'member_blob', ?2, 'import_ordinal', 999, 'cfg_condition', 'atom f')
             )))",
            rusqlite::params![facade_sum, facade_blob],
        )
        .unwrap();
        // Add a named blocker so `subjects` visits `crate::ns_probe` in both namespaces.
        let facade_owner: i64 = conn
            .query_row(
                "SELECT owner_handle FROM rust_resolution_unit_summary_binding_owners
                 WHERE summary_id=?1 AND kind='module' AND module_path='crate' LIMIT 1",
                [facade_sum],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_blockers(
               summary_id, owner_handle, namespace, name, reason, boundary,
               evidence_unit_key, evidence_module_path, evidence_kind, blocker_ordinal,
               evidence_form, evidence_member_ordinal, evidence_import_ordinal
             ) VALUES
               (?1, ?2, 'type', 'ns_probe', 'unknown_activation', 'workspace_local', zeroblob(32), 'crate', 'import', 9991, 'local', ?3, 999),
               (?1, ?2, 'macro', 'ns_probe', 'unknown_activation', 'workspace_local', zeroblob(32), 'crate', 'import', 9992, 'local', ?3, 999)",
            rusqlite::params![facade_sum, facade_owner, facade_member_ordinal],
        )
        .unwrap();
        let macro_inv = query_inv(facade_sum, "crate", "macro", "ns_probe", app_sum, "crate");
        assert!(
            macro_inv
                .iter()
                .any(|d| d.contains("\"namespace\":\"macro\"")),
            "type conditional witness must NOT suppress macro unknown_activation (#14762): {macro_inv:?}"
        );
        let type_inv = query_inv(facade_sum, "crate", "type", "ns_probe", app_sum, "crate");
        assert_eq!(
            type_inv.len(),
            1,
            "matching type unknown_activation must be deduplicated by type conditional witness: {type_inv:?}"
        );
        assert!(type_inv[0].contains("\"UnknownActivation\""));
    }

    #[test]
    #[hardwon(
        "#15292: witness-only access_domain damage must preserve intact namespace while row-level damage fails closed in all namespaces"
    )]
    fn rust_cfg_damaged_access_domain_preserves_intact_namespace() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::{
            PUBLISHED_OPEN_INVENTORY, SELECTED_MODULE_PLACEMENTS_FILL_SQL,
        };
        use brokk_bifrost_store::analyzer::store::sealed_families::Fixture;
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['provider','app']\nresolver='2'\n",
            )
            .file(
                "provider/Cargo.toml",
                "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "provider/src/lib.rs",
                "pub mod inner {\n\
                     #[cfg(unknown_flag)]\n\
                     pub fn maybe() -> i32 { 1 }\n\
                 }\n\
                 pub mod other {}\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n",
            )
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision
             FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute(
            "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path)
             SELECT row_number() OVER(),blob_id,'rust','rust',rel_path
             FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))",
            [],
        )
        .unwrap();
        conn.execute_batch(SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .unwrap();
        let unit_sum = |crate_name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE context.crate_name=?1",
                [crate_name],
                |r| r.get(0),
            )
            .unwrap()
        };
        let provider_sum = unit_sum("provider");
        let app_sum = unit_sum("app");
        let query_inv = |ns: &str, req: i64, req_mod: &str| {
            conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params![provider_sum, "crate::inner", ns, "maybe", req, req_mod],
                    |r| r.get::<_, Option<String>>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        };

        let _fixture = Fixture::new(&conn);
        let orig_detail: Vec<u8> = conn
            .query_row(
                "SELECT detail FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::inner::maybe'",
                [provider_sum],
                |r| r.get(0),
            )
            .unwrap();

        // 1. Witness-level access_domain damage with intact `namespace: "value"`:
        //    must fail closed in `value` for all requesters, and stay empty in `type` and `macro`.
        for (label, corrupt_sql) in [
            (
                "missing access_domain key",
                "jsonb_remove(detail,'$.evidence[0].access_domain')",
            ),
            (
                "integer access_domain",
                "jsonb_set(detail,'$.evidence[0].access_domain',42)",
            ),
            (
                "malformed access_domain",
                "jsonb_set(detail,'$.evidence[0].access_domain','bogus')",
            ),
            (
                "non-ancestor access_domain",
                "jsonb_set(detail,'$.evidence[0].access_domain','crate::other')",
            ),
        ] {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps SET detail=?2
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::inner::maybe'",
                rusqlite::params![provider_sum, orig_detail],
            )
            .unwrap();
            conn.execute(
                &format!(
                    "UPDATE rust_resolution_unit_summary_gaps SET detail={corrupt_sql}
                     WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::inner::maybe'"
                ),
                [provider_sum],
            )
            .unwrap();
            for (req, req_mod) in [(provider_sum, "crate::other"), (app_sum, "crate")] {
                let val = query_inv("value", req, req_mod);
                assert!(
                    val.iter().any(|d| d.contains("\"UnknownActivation\"")),
                    "{label}: value namespace must fail closed for ({req},{req_mod}): {val:?}"
                );
                let ty = query_inv("type", req, req_mod);
                assert!(
                    ty.is_empty(),
                    "{label}: intact value namespace must NOT bleed into type namespace for ({req},{req_mod}): {ty:?}"
                );
                let mac = query_inv("macro", req, req_mod);
                assert!(
                    mac.is_empty(),
                    "{label}: intact value namespace must NOT bleed into macro namespace for ({req},{req_mod}): {mac:?}"
                );
            }
        }

        // 2. Row-level damage or damaged namespace alongside damaged access_domain
        //    must still fail closed in ALL namespaces (`value`, `type`, `macro`).
        for (label, corrupt_sql) in [
            (
                "evidence_count mismatch (row_damaged)",
                "jsonb_set(detail,'$.evidence_count',2)",
            ),
            (
                "non-object evidence element (row_damaged)",
                "jsonb('{\"evidence_count\":1,\"evidence\":[\"bad\"]}')",
            ),
            (
                "missing namespace + bogus access_domain",
                "jsonb_set(jsonb_remove(detail,'$.evidence[0].namespace'),'$.evidence[0].access_domain','bogus')",
            ),
        ] {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps SET detail=?2
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::inner::maybe'",
                rusqlite::params![provider_sum, orig_detail],
            )
            .unwrap();
            conn.execute(
                &format!(
                    "UPDATE rust_resolution_unit_summary_gaps SET detail={corrupt_sql}
                     WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::inner::maybe'"
                ),
                [provider_sum],
            )
            .unwrap();
            for ns in ["value", "type", "macro"] {
                let res = query_inv(ns, app_sum, "crate");
                assert!(
                    res.iter().any(|d| d.contains("\"UnknownActivation\"")),
                    "{label}: must fail closed in {ns} namespace: {res:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#15082: warm cfg-only edits in an upstream crate must propagate through cross-crate globs and preserve body-edit cutoff"
    )]
    fn rust_cfg_cross_crate_warm_edit_matches_fresh() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let make_project = |provider_src: &str| {
            InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[workspace]\nmembers=['provider','facade','reexport','app']\nresolver='2'\n",
                )
                .file(
                    "provider/Cargo.toml",
                    "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("provider/src/lib.rs", provider_src)
                .file(
                    "facade/Cargo.toml",
                    "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n",
                )
                .file(
                    "facade/src/lib.rs",
                    "pub use provider::upstream::*;\npub use provider::upstream as up;\n",
                )
                .file(
                    "reexport/Cargo.toml",
                    "[package]\nname='reexport'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n",
                )
                .file(
                    "reexport/src/lib.rs",
                    "pub use facade::*;\npub mod trans { pub use facade::up::*; }\n",
                )
                .file(
                    "app/Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\nreexport={path='../reexport'}\n",
                )
                .file("app/src/lib.rs", "pub fn probe() {}")
                .build()
        };
        let private_v1 = "pub mod upstream { pub fn helper() { let _ = 1; } #[cfg(unknown_flag)] fn maybe() {} }";
        let private_body_edit = "pub mod upstream { pub fn helper() { let _ = 2; } #[cfg(unknown_flag)] fn maybe() {} }";
        let public_fn = "pub mod upstream { pub fn helper() { let _ = 2; } #[cfg(unknown_flag)] pub fn maybe() {} }";
        let public_fn_body_edit = "pub mod upstream { pub fn helper() { let _ = 3; } #[cfg(unknown_flag)] pub fn maybe() {} }";
        let public_type = "pub mod upstream { pub fn helper() { let _ = 3; } #[cfg(unknown_flag)] pub struct maybe { _x: u8 } }";
        let crate_vis = "pub mod upstream { pub fn helper() { let _ = 3; } #[cfg(unknown_flag)] pub(crate) fn maybe() {} }";

        let project = make_project(private_v1);
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let check_all = |ws: brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
                         proj: &BuiltInlineTestProject,
                         expected|
         -> brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer {
            check_cfg_paths(
                proj,
                &ws,
                "app/src/lib.rs",
                &[
                    ("facade::maybe", expected),
                    ("reexport::maybe", expected),
                    ("reexport::trans::maybe", expected),
                ],
            )
        };
        let live_summary_id = |ws: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
                               crate_name: &'static str|
         -> (i64, Vec<u8>) {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                ws.store().unwrap().as_ref(),
            )
            .conn
            .execute(move |conn| {
                conn.query_row(
                    "SELECT s.summary_id, s.interface_digest
                         FROM resolution_unit_summary_versions v
                         JOIN resolution_unit_summaries s USING(summary_id)
                         JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                         WHERE v.lang='rust' AND v.valid_until IS NULL
                           AND c.crate_name=?1 AND c.target_kind='lib'",
                    [crate_name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap()
        };

        let workspace = check_all(workspace, &project, NoDefinition);
        let (_, provider_iface_1) = live_summary_id(&workspace, "provider");
        let (facade_id_1, _) = live_summary_id(&workspace, "facade");
        let (reexport_id_1, _) = live_summary_id(&workspace, "reexport");

        let provider_file = project.file("provider/src/lib.rs");
        // Body edit on private cfg-unknown item must preserve interface digest and reuse consumers.
        provider_file.write(private_body_edit).unwrap();
        let workspace =
            workspace.update(&std::collections::BTreeSet::from([provider_file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let (_, provider_iface_2) = live_summary_id(&workspace, "provider");
        let (facade_id_2, _) = live_summary_id(&workspace, "facade");
        let (reexport_id_2, _) = live_summary_id(&workspace, "reexport");
        assert_eq!(
            provider_iface_1, provider_iface_2,
            "body edit changed provider interface digest"
        );
        assert_eq!(
            facade_id_1, facade_id_2,
            "body edit invalidated facade summary"
        );
        assert_eq!(
            reexport_id_1, reexport_id_2,
            "body edit invalidated reexport summary"
        );
        let workspace = check_all(workspace, &project, NoDefinition);

        // Toggle private -> pub: must invalidate facade and reexport (both direct and transitive).
        provider_file.write(public_fn).unwrap();
        let workspace =
            workspace.update(&std::collections::BTreeSet::from([provider_file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let workspace = check_all(workspace, &project, Incomplete);
        let fresh_pub = make_project(public_fn);
        let _ = check_all(
            fresh_pub.workspace_analyzer(AnalyzerConfig::default()),
            &fresh_pub,
            Incomplete,
        );

        // Body edit with public cfg-unknown item present must still preserve interface digest and reuse consumers.
        let (_, provider_iface_pub1) = live_summary_id(&workspace, "provider");
        let (facade_id_pub1, _) = live_summary_id(&workspace, "facade");
        let (reexport_id_pub1, _) = live_summary_id(&workspace, "reexport");
        provider_file.write(public_fn_body_edit).unwrap();
        let workspace =
            workspace.update(&std::collections::BTreeSet::from([provider_file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let (_, provider_iface_pub2) = live_summary_id(&workspace, "provider");
        let (facade_id_pub2, _) = live_summary_id(&workspace, "facade");
        let (reexport_id_pub2, _) = live_summary_id(&workspace, "reexport");
        assert_eq!(
            provider_iface_pub1, provider_iface_pub2,
            "body edit with public cfg item changed provider interface digest"
        );
        assert_eq!(
            facade_id_pub1, facade_id_pub2,
            "body edit with public cfg item invalidated facade"
        );
        assert_eq!(
            reexport_id_pub1, reexport_id_pub2,
            "body edit with public cfg item invalidated reexport"
        );
        let workspace = check_all(workspace, &project, Incomplete);

        // Namespace change (value fn -> type struct with brace fields): value call becomes complete NoDefinition.
        provider_file.write(public_type).unwrap();
        let workspace =
            workspace.update(&std::collections::BTreeSet::from([provider_file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let workspace = check_all(workspace, &project, NoDefinition);
        let fresh_type = make_project(public_type);
        let _ = check_all(
            fresh_type.workspace_analyzer(AnalyzerConfig::default()),
            &fresh_type,
            NoDefinition,
        );

        // pub -> pub(crate): external crates see complete NoDefinition.
        provider_file.write(crate_vis).unwrap();
        let workspace = workspace.update(&std::collections::BTreeSet::from([provider_file]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let _ = check_all(workspace, &project, NoDefinition);
    }

    fn check_cfg_paths(
        project: &BuiltInlineTestProject,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        rel_path: &str,
        cases: &[(
            &str,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
        )],
    ) -> brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer {
        let file = project.file(rel_path);
        let mut source = String::from("pub fn probe() {\n");
        let mut spans = Vec::new();
        for &(path, status) in cases {
            let name = path.rsplit("::").next().unwrap();
            source.push_str(&format!("    {path}"));
            let end = source.len();
            source.push_str("();\n");
            spans.push((path, end - name.len(), end, status));
        }
        source.push('}');
        file.write(&source).unwrap();
        let analyzer = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        check_cfg_spans(&analyzer, file, source, &spans);
        analyzer
    }

    fn check_cfg_spans(
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        file: brokk_bifrost_core::analyzer::ProjectFile,
        source: String,
        cases: &[(
            &str,
            usize,
            usize,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
        )],
    ) -> Vec<Vec<String>> {
        use brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        let requests = cases
            .iter()
            .map(|&(_, start, end, _)| DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(end),
            })
            .collect();
        let results = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            requests,
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert_eq!(results.len(), cases.len());
        for ((answer, _), (path, _, _, status)) in results.iter().zip(cases) {
            assert_eq!(&answer.status, status, "{path} {answer:?}");
            let completion = &answer.incomplete_evidence.as_ref().unwrap().completion;
            if *status == DefinitionLookupStatus::Incomplete {
                assert!(
                    matches!(completion, ResolutionCompletion::Incomplete(reasons)
                    if reasons.iter().next().is_some()),
                    "{path} {answer:?}"
                );
            } else {
                assert_eq!(
                    completion,
                    &ResolutionCompletion::Complete,
                    "{path} {answer:?}"
                );
            }
        }
        results
            .iter()
            .map(|(answer, _)| {
                answer
                    .definitions
                    .iter()
                    .map(|definition| definition.fq_name())
                    .collect()
            })
            .collect()
    }

    /// The provider and consumer crates the function-local `use` cases read.
    fn local_use_project(edition: &str, provider: &str) -> BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['provider','consumer']\nresolver='2'\n",
            )
            .file(
                "provider/Cargo.toml",
                "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("provider/src/lib.rs", provider)
            .file(
                "consumer/Cargo.toml",
                format!("[package]\nname='consumer'\nversion='0.1.0'\nedition='{edition}'\n[dependencies]\nprovider={{path='../provider'}}\n"),
            )
            .file("consumer/src/lib.rs", "")
            .build()
    }

    /// Look up the name after `^` in each function body, with `items` beside
    /// the functions at the crate root.
    fn check_local_uses(
        project: &BuiltInlineTestProject,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        items: &str,
        cases: &[(
            &str,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
            &[&str],
        )],
    ) -> brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer {
        let file = project.file("consumer/src/lib.rs");
        let mut source = format!("{items}\n");
        let mut spans = Vec::new();
        for (index, &(body, status, _)) in cases.iter().enumerate() {
            let (before, after) = body.split_once('^').expect("one marked name");
            source.push_str(&format!("pub fn case_{index}() {{ {before}"));
            let start = source.len();
            let name = after
                .find(|next: char| !next.is_alphanumeric() && next != '_')
                .expect("a name ends inside its body");
            source.push_str(&format!("{after} }}\n"));
            spans.push((body, start, start + name, status));
        }
        file.write(&source).unwrap();
        let workspace = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let targets = check_cfg_spans(&workspace, file, source, &spans);
        for ((body, _, expected), targets) in cases.iter().zip(targets) {
            assert_eq!(targets, *expected, "{body}");
        }
        workspace
    }

    #[test]
    #[hardwon(
        "#22717: the first segment of a function-local use skipped the names the function binds, which gave a wrong target or a complete absence"
    )]
    fn rust_function_local_use_starts_at_its_own_scope() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        let project = local_use_project(
            "2021",
            "pub mod m { pub struct Gen; pub mod deep { pub struct D; } }\npub enum E { A }\npub struct Top;\n",
        );
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        check_local_uses(
            &project,
            &workspace,
            r"
            pub struct Z;
            pub mod k { pub struct Z; pub mod n { pub struct Y; } }
            pub mod n { pub struct Wrong; }
            pub mod inner { pub struct I; }
            pub enum L { V, W }
            use crate::k::n as outer;
            pub mod same { pub fn same() {} pub fn other() {} }
            pub mod x { pub struct T; pub struct OnlyX; }
            pub mod y { pub struct T; }
            pub mod v { pub fn provider() {} }
            pub mod own { pub mod own { pub struct O; } }
            pub mod twin { pub mod twin { pub mod twin {} } }
            pub mod w { pub mod provider { pub enum E { B } } }
            pub mod z { pub enum provider { Top } }
            ",
            &[
                // An import in the same function hides the outer name.
                ("use crate::k::Z; use ^Z as R;", Resolved, &["consumer.k.Z"]),
                ("use crate::k::n; use n::^Y;", Resolved, &["consumer.k.n.Y"]),
                // The import itself is unresolved, and says so.
                ("use crate::k::n; use n::^Wrong;", Incomplete, &[]),
                // An enclosing block binds the head for a nested block.
                (
                    "use provider::m; { use m::deep::^D; }",
                    Resolved,
                    &["provider.m.deep.D"],
                ),
                (
                    "use crate::k as a; use a::n as b; use b::^Y;",
                    Resolved,
                    &["consumer.k.n.Y"],
                ),
                ("use provider::E; use E::^A;", Resolved, &["provider.E.A"]),
                // An import binds only the namespaces its target has.
                (
                    "use same::same; use same::^other;",
                    Resolved,
                    &["consumer.same.other"],
                ),
                // A name the function binds hides a dependency of that name.
                (
                    "use crate::k as provider; use provider::^Z;",
                    Resolved,
                    &["consumer.k.Z"],
                ),
                (
                    "use crate::w::provider; use provider::^E;",
                    Resolved,
                    &["consumer.w.provider.E"],
                ),
                (
                    "mod provider { pub enum E {} } use provider::^E;",
                    Incomplete,
                    &[],
                ),
                (
                    "use crate::v::provider; use provider::^E;",
                    Resolved,
                    &["provider.E"],
                ),
                // Only the first segment can name a dependency.
                ("use crate::w as b; use b::provider::^m;", Incomplete, &[]),
                (
                    "use crate::z::provider; use provider::^Top;",
                    Resolved,
                    &["consumer.z.provider.Top"],
                ),
                // A local glob binds the head too.
                ("use crate::k::*; use n::^Y;", Resolved, &["consumer.k.n.Y"]),
                // A sibling import binds the head that this one rebinds.
                (
                    "use crate::same as x; use x::^other as x;",
                    Incomplete,
                    &["consumer.same.other"],
                ),
                // An import never names itself.
                ("use own::^own;", Resolved, &["consumer.own.own"]),
                (
                    "use own::own; use own::^O;",
                    Resolved,
                    &["consumer.own.own.O"],
                ),
                // Two imports write one path, but only the second one sees
                // the name that the first one binds.
                (
                    "use twin::^twin; use twin::twin as other;",
                    Resolved,
                    &["consumer.twin.twin"],
                ),
                (
                    "use twin::twin; use twin::^twin as other;",
                    Resolved,
                    &["consumer.twin.twin.twin"],
                ),
                // `self` names the module before it.
                (
                    "use crate::k as a; use a::n::{^self as b};",
                    Resolved,
                    &["consumer.k.n"],
                ),
                // The solver publishes no route for an import without a name.
                ("use crate::k as a; use a::^Z as _;", Incomplete, &[]),
                // The module binds this head and the block does not.
                ("use outer::^Y as _;", Resolved, &["consumer.k.n.Y"]),
                ("{ use outer::^Y as _; }", Resolved, &["consumer.k.n.Y"]),
                (
                    "use crate::n as outer; { use outer::^Wrong as W; }",
                    Resolved,
                    &["consumer.n.Wrong"],
                ),
                // A path keyword and a leading `::` never read local names.
                (
                    "use crate::k::n; use self::n::^Wrong;",
                    Resolved,
                    &["consumer.n.Wrong"],
                ),
                (
                    "use crate::k as provider; use ::provider::m::^Gen;",
                    Resolved,
                    &["provider.m.Gen"],
                ),
                // The crate rows place no item a function declares. Such an
                // item still hides the outer one.
                ("mod only { pub struct I; } use only::^I;", Incomplete, &[]),
                (
                    "mod inner { pub struct J; } use inner::^I;",
                    Incomplete,
                    &[],
                ),
                ("enum L { V } use L::^W;", Incomplete, &[]),
                ("enum L { V } { use L::^V; }", Incomplete, &[]),
                ("struct Z; use ^Z as R;", Incomplete, &[]),
                // Both alternatives of an undecided cfg stay possible.
                (
                    "#[cfg(a)] use crate::x as c; #[cfg(not(a))] use crate::y as c; use c::^T;",
                    Incomplete,
                    &[],
                ),
            ],
        );
    }

    /// The namespaces in which the standard prelude stays evidence for each
    /// unanswered span, and whether the answer proves that the name reaches it.
    fn prelude_evidence_at(
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        file: brokk_bifrost_core::analyzer::ProjectFile,
        source: String,
        spans: &[std::ops::Range<usize>],
    ) -> Vec<(Vec<String>, bool)> {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        let requests = spans
            .iter()
            .map(|span| DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(span.start),
                end_byte: Some(span.end),
            })
            .collect();
        resolve_definition_batch_with_trace(
            workspace.analyzer(),
            requests,
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .into_iter()
        .map(|(answer, _)| {
            assert!(answer.definitions.is_empty(), "{answer:?}");
            assert!(
                matches!(
                    answer.status,
                    DefinitionLookupStatus::Incomplete
                        | DefinitionLookupStatus::UnresolvableImportBoundary
                ),
                "{answer:?}"
            );
            let namespaces = answer
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.kind == "rust_prelude_item")
                .map(|diagnostic| {
                    let evidence: serde_json::Value =
                        serde_json::from_str(&diagnostic.message).unwrap();
                    evidence["namespace"].as_str().unwrap().to_owned()
                })
                .collect();
            let proven = matches!(
                &answer.incomplete_evidence.as_ref().unwrap().completion,
                ResolutionCompletion::Incomplete(reasons) if reasons.iter().any(|reason| matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary { provenance: Some(_), .. }
                ))
            );
            (namespaces, proven)
        })
        .collect()
    }

    #[test]
    #[hardwon(
        "#22866: a function-local use kept the prelude item as evidence for a name that its own block binds"
    )]
    fn rust_function_local_use_drops_only_a_hidden_prelude_item() {
        let project = local_use_project("2021", "");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cases: &[(&str, &[&str])] = &[
            // The block binds the name in the namespace the prelude has it in.
            ("struct Option; use ^Option as A;", &[]),
            ("use ^Option as A; enum Option {}", &[]),
            ("mod Option {} use ^Option as A;", &[]),
            ("fn drop() {} use ^drop as A;", &[]),
            ("struct Some; use ^Some as A;", &[]),
            ("struct Option; { struct Z; { use ^Option as A; } }", &[]),
            ("struct Option; fn g() { use ^Option as A; }", &[]),
            ("#[cfg(all())] struct Option; use ^Option as A;", &[]),
            // An outer block hides the prelude whatever an inner one binds.
            (
                "struct Option; { #[cfg(unk)] struct Option; use ^Option as A; }",
                &[],
            ),
            ("struct Option; { use absent::*; use ^Option as A; }", &[]),
            // The prelude also has a derive macro `Clone`.
            ("trait Clone {} use ^Clone as A;", &["macro"]),
            // The block binds the name in another namespace only.
            ("struct drop {} use ^drop as A;", &["value"]),
            ("mod drop {} use ^drop as A;", &["value"]),
            ("enum Some {} use ^Some as A;", &["value"]),
            ("fn Option() {} use ^Option as A;", &["type"]),
            ("const Option: u8 = 0; use ^Option as A;", &["type"]),
            // The block binding is inactive or undecided.
            ("#[cfg(false)] struct Option; use ^Option as A;", &["type"]),
            ("#[cfg(any())] fn drop() {} use ^drop as A;", &["value"]),
            ("#[cfg(unk)] struct Option; use ^Option as A;", &["type"]),
            ("use absent::Option; use ^Option as A;", &["type"]),
            // Neither a sibling block nor the function around a module is a
            // scope of the import.
            ("{ struct Option; } use ^Option as A;", &["type"]),
            ("struct Option; mod g { use ^Option as A; }", &["type"]),
        ];
        let file = project.file("consumer/src/lib.rs");
        let mut source = String::new();
        let mut spans = Vec::new();
        for (index, (body, _)) in cases.iter().enumerate() {
            let (before, after) = body.split_once('^').expect("one marked name");
            source.push_str(&format!("pub fn case_{index}() {{ {before}"));
            let start = source.len();
            let name = after.find(' ').expect("a name ends inside its body");
            source.push_str(&format!("{after} }}\n"));
            spans.push(start..start + name);
        }
        file.write(&source).unwrap();
        let workspace = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let answers = prelude_evidence_at(&workspace, file, source, &spans);
        assert_eq!(answers.len(), cases.len());
        for ((body, expected), (namespaces, _)) in cases.iter().zip(answers) {
            assert_eq!(namespaces, *expected, "{body}");
        }
    }

    #[test]
    #[hardwon(
        "#22866: a function-local use kept the prelude item as evidence for a name that its own block binds"
    )]
    fn rust_function_local_use_hides_the_prelude_per_crate() {
        // Only `a` and `c` declare the feature that activates the block's item.
        let source = "pub fn f() { #[cfg(feature = \"local\")] struct Option; use Option as A; }\n";
        let start = source.find("use Option").unwrap() + "use ".len();
        let span = start..start + "Option".len();
        let manifest = |name: &str, features: &str| {
            format!(
                "[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[features]\n{features}"
            )
        };
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['a','b','c']\nresolver='2'\n",
            )
            .file("a/Cargo.toml", manifest("a", "local=[]\n"))
            .file("b/Cargo.toml", manifest("b", ""))
            .file("c/Cargo.toml", manifest("c", "local=[]\n"))
            .file(
                "a/src/lib.rs",
                "#[path = \"../../shared/a.rs\"] pub mod a;\n#[path = \"../../shared/ab.rs\"] pub mod ab;\n#[path = \"../../shared/ac.rs\"] pub mod ac;\n",
            )
            .file(
                "b/src/lib.rs",
                "#[path = \"../../shared/ab.rs\"] pub mod ab;\n#[path = \"../../shared/b.rs\"] pub mod b;\n",
            )
            .file(
                "c/src/lib.rs",
                "#[path = \"../../shared/ac.rs\"] pub mod ac;\n",
            )
            .file("shared/a.rs", source)
            .file("shared/b.rs", source)
            .file("shared/ab.rs", source)
            .file("shared/ac.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        for (path, expected) in [
            ("shared/a.rs", &[][..]),
            ("shared/ac.rs", &[]),
            ("shared/b.rs", &["type"]),
            // `a` hides the prelude item and `b` still reaches it.
            ("shared/ab.rs", &["type"]),
        ] {
            let [(namespaces, proven)] = prelude_evidence_at(
                &workspace,
                project.file(path),
                source.to_owned(),
                std::slice::from_ref(&span),
            )
            .try_into()
            .expect("one answer");
            assert_eq!(namespaces, expected, "{path}");
            assert!(!proven, "{path}: some crate or cfg can bind the name");
        }
    }

    #[test]
    #[hardwon(
        "#22717: reading the names of the function first must not lose the module lookup of edition 2015 or of a name the function does not bind"
    )]
    fn rust_function_local_use_keeps_its_module_lookup() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        const MODULES: &str = "pub mod m { pub struct R; } pub mod o { pub struct R; }";
        for (edition, items, body, status, targets) in [
            // In edition 2015 a `use` path starts at the crate root.
            (
                "2015",
                MODULES,
                "use o as m; use m::^R;",
                Resolved,
                ["consumer.m.R"],
            ),
            (
                "2021",
                MODULES,
                "use o as m; use m::^R;",
                Resolved,
                ["consumer.o.R"],
            ),
            (
                "2015",
                MODULES,
                "use o as m; use ^m as other;",
                Incomplete,
                ["consumer.m"],
            ),
            (
                "2021",
                MODULES,
                "use o as m; use ^m as other;",
                Resolved,
                ["consumer.o"],
            ),
            // Only the module's glob reaches this name.
            (
                "2021",
                "use provider::*;",
                "use ^m as other;",
                Incomplete,
                ["provider.m"],
            ),
        ] {
            let project = local_use_project(edition, "pub mod m { pub struct Gen; }");
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            check_local_uses(&project, &workspace, items, &[(body, status, &targets)]);
        }
    }

    #[test]
    #[hardwon(
        "#22717: an edit must move a function-local use to the binding a fresh analysis finds"
    )]
    fn rust_function_local_use_warm_edit_matches_fresh() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::*;
        const ITEMS: &str = "pub mod m { pub struct Gen; }";
        const LOCAL: &str = "use provider::m; use m::^Gen;";
        const OUTER: &str = "use m::^Gen;";
        const WITH: &str = "pub mod m { pub struct Gen; }";
        const WITHOUT: &str = "pub mod m { pub struct Other; }";
        let project = local_use_project("2021", WITH);
        let mut workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let provider = project.file("provider/src/lib.rs");
        for (source, body, status, targets) in [
            (WITH, LOCAL, Resolved, &["provider.m.Gen"][..]),
            (WITHOUT, LOCAL, Incomplete, &[]),
            (WITHOUT, OUTER, Resolved, &["consumer.m.Gen"]),
            (WITH, LOCAL, Resolved, &["provider.m.Gen"]),
        ] {
            provider.write(source).unwrap();
            workspace = workspace.update(&std::collections::BTreeSet::from([provider.clone()]));
            let cases = [(body, status, targets)];
            workspace = check_local_uses(&project, &workspace, ITEMS, &cases);
            let fresh = local_use_project("2021", source);
            let fresh_workspace = fresh.workspace_analyzer(AnalyzerConfig::default());
            check_local_uses(&fresh, &fresh_workspace, ITEMS, &cases);
        }
    }

    #[test]
    #[hardwon("#11834: a decided-false cfg mod kept unrelated crate-root lookups incomplete")]
    fn selected_placement_gap_requires_every_membership_to_be_known_inactive() {
        use brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        use brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code;
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        // A small relational boundary fixture exercises the real selected SQL
        // and cfg evaluator, including absent context and multiple memberships.
        conn.execute_batch("CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path);
            CREATE TABLE source_rust_declaration_properties(blob_id,declaration_id,declaration_kind,cfg_condition,derive_helper_attributes,builtin_derives,nearest_declaration_boundary);
            CREATE INDEX source_rust_declaration_properties_derive_helpers ON source_rust_declaration_properties(blob_id);
            CREATE INDEX source_rust_declaration_properties_builtin_derives ON source_rust_declaration_properties(blob_id);
            CREATE TABLE source_native_declaration_bridges(blob_id,declaration_id,source_site);
            CREATE TABLE resolution_gap_reasons(blob_id,site,origin,reason,
                PRIMARY KEY(blob_id,reason)) WITHOUT ROWID;
            CREATE INDEX resolution_gap_reasons_site ON resolution_gap_reasons(blob_id,site);
            CREATE TABLE resolution_rust_declaration_authorities(blob_id,semantic_key,module_declaration);
            CREATE TEMP TABLE selected_rust_container_placements(mount_ordinal,module_declaration,summary_id,container_path,blob_id);
            CREATE TEMP TABLE surface_dense(blob_id,id_space,dense_id,surface_ordinal);
            CREATE TABLE rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,activation,source_site_kind,source_site_surface_ordinal);
            CREATE TABLE rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal,placement,module_path,attachment,depth_capped,source_oid,parse_variant);
            CREATE TABLE rust_resolution_unit_summary_gaps(summary_id,subject,gap_kind,detail);
            CREATE TABLE source_rust_inner_attributes(blob_id,name);
            CREATE TABLE source_rust_macro_inputs(blob_id,cfg_condition,native_gap_site);
            CREATE INDEX source_rust_macro_inputs_conditional_frontier ON source_rust_macro_inputs(blob_id);
            CREATE TABLE selected_workspace_file_versions(lang,blob_oid,parse_variant,generation,rel_path);
            CREATE TABLE blobs(id,lang,blob_oid,parse_variant,generation);
            CREATE TABLE resolution_unit_summary_members(summary_id,member_ordinal,rel_path);
            CREATE INDEX resolution_unit_summary_members_path ON resolution_unit_summary_members(rel_path);
            CREATE TEMP TABLE selected_unit_member_blobs(summary_id,member_ordinal,blob_id);
            CREATE TEMP TABLE selected_rust_unit_summaries(summary_id);
            CREATE TEMP TABLE selected_rust_unverified_summaries(summary_id);
            CREATE TEMP TABLE selected_rust_missing_summaries(
                unit_key BLOB PRIMARY KEY CHECK(length(unit_key)=32), manifest_path TEXT
            ) WITHOUT ROWID, STRICT;
            CREATE TEMP TABLE selected_rust_roster_state(
                roster_bindings_valid INTEGER NOT NULL CHECK(roster_bindings_valid IN (0,1))
            ) STRICT;
            CREATE TABLE rust_resolution_unit_summary_contexts(summary_id,cfg_atoms);
            INSERT INTO selected_resolution_mounts VALUES(0,1,'rust','src/lib.rs');
            INSERT INTO source_rust_declaration_properties VALUES(1,0,5,'atom windows',NULL,NULL,0);
            INSERT INTO source_native_declaration_bridges VALUES(1,0,10);
            INSERT INTO selected_workspace_file_versions VALUES('rust','blob','',1,'src/lib.rs');
            INSERT INTO blobs VALUES(1,'rust','blob','',1);
            INSERT INTO resolution_unit_summary_members VALUES(1,0,'src/lib.rs'),(2,0,'src/lib.rs');
            INSERT INTO selected_unit_member_blobs VALUES(1,0,1),(2,0,1);").unwrap();
        let origin = gap_origin_code(LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnsupportedPlacementBoundary,
        ));
        conn.execute(
            "INSERT INTO resolution_gap_reasons VALUES(1,10,?1,20)",
            [origin],
        )
        .unwrap();
        let query = pinned("rust_point_derive_helper_conditions");
        let closed = || {
            let mut result = None;
            for reached in ["[[0,20]]", "[[0,null]]"] {
                let value = conn
                    .prepare(&query.sql)
                    .unwrap()
                    .exists(rusqlite::params![
                        gap_origin_code(LoweringGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedScopeOrBinder
                        )),
                        reached,
                        gap_origin_code(LoweringGapOrigin::Extracted(
                            ResolutionGapKind::GeneratedItemSurface
                        )),
                        origin,
                    ])
                    .unwrap();
                if let Some(previous) = result {
                    assert_eq!(previous, value, "concrete and whole-mount decisions agree");
                }
                result = Some(value);
            }
            result.unwrap()
        };
        let active_query = pinned("rust_point_active_placed_modules");
        let placed = || {
            let values = ["[[0,20]]", "[[0,null]]"].map(|reached| {
                conn.prepare(&active_query.sql)
                    .unwrap()
                    .exists(rusqlite::params![origin, reached])
                    .unwrap()
            });
            assert_eq!(
                values[0], values[1],
                "active eligibility is shared by reason and mount reads"
            );
            values[0]
        };
        assert!(!closed(), "no selected membership");
        brokk_bifrost_store::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 1)
            .unwrap();
        assert!(!closed(), "missing context");
        let described = serde_json::to_string(&["target_endian = \"little\"", "unix"]).unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts VALUES(1,?1)",
            [&described],
        )
        .unwrap();
        assert!(closed(), "one known false membership");
        brokk_bifrost_store::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 2)
            .unwrap();
        assert!(!closed(), "second membership missing context");
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts VALUES(2,'[]')",
            [],
        )
        .unwrap();
        assert!(!closed(), "second membership unknown");
        conn.execute("UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[\"windows\"]' WHERE summary_id=2", []).unwrap();
        assert!(!closed(), "second membership active");
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms=?1 WHERE summary_id=2",
            [&described],
        )
        .unwrap();
        assert!(closed(), "all memberships false");
        brokk_bifrost_analysis::analyzer::store::clear_selected_rust_units_for_test(&conn).unwrap();
        brokk_bifrost_analysis::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 1)
            .unwrap();
        conn.execute_batch(
            "UPDATE source_rust_declaration_properties SET cfg_condition='atom unix';
            INSERT INTO surface_dense VALUES(1,2,0,99);
            INSERT INTO selected_workspace_file_versions VALUES('rust','child','',1,'src/x.rs');
            INSERT INTO blobs VALUES(2,'rust','child','',1);
            INSERT INTO selected_rust_container_placements VALUES(1,NULL,1,'crate::x',2);
            INSERT INTO rust_resolution_unit_summary_walk_occurrences VALUES
              (1,0,0,NULL,'src/lib.rs',1,'root',NULL),
              (1,1,1,0,'src/x.rs',1,'module_declaration',99);
            INSERT INTO rust_resolution_unit_summary_walk_rows VALUES
              (1,0,'root','crate','complete',0,'blob',''),
              (1,1,'mod_declaration','crate::x','complete',0,'child','');",
        )
        .unwrap();
        assert!(placed(), "active with exact complete child placement");
        assert!(
            !closed(),
            "Active+placed must never enter the global closed set"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[]' WHERE summary_id=2",
            [],
        )
        .unwrap();
        brokk_bifrost_analysis::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 2)
            .unwrap();
        assert!(!placed(), "mixed placed and unknown membership");
        brokk_bifrost_analysis::analyzer::store::clear_selected_rust_units_for_test(&conn).unwrap();
        brokk_bifrost_analysis::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 1)
            .unwrap();
        conn.execute("UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[\"unix\"]' WHERE summary_id=2", []).unwrap();
        for (change, restore, reason) in [
            (
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET activation=-1 WHERE placement_ordinal=0",
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET activation=1 WHERE placement_ordinal=0",
                "enclosing occurrence activation unknown",
            ),
            (
                "INSERT INTO source_native_declaration_bridges VALUES(1,1,11); INSERT INTO source_rust_declaration_properties VALUES(1,1,5,'atom windows',NULL,NULL,0); INSERT INTO surface_dense VALUES(1,2,1,100); UPDATE rust_resolution_unit_summary_walk_occurrences SET source_site_surface_ordinal=100,activation=0 WHERE placement_ordinal=1",
                "DELETE FROM source_native_declaration_bridges WHERE declaration_id=1; DELETE FROM source_rust_declaration_properties WHERE declaration_id=1; DELETE FROM surface_dense WHERE dense_id=1; UPDATE rust_resolution_unit_summary_walk_occurrences SET source_site_surface_ordinal=99,activation=1 WHERE placement_ordinal=1",
                "opposite-cfg sibling declaration cannot place this declaration",
            ),
            (
                "DELETE FROM rust_resolution_unit_summary_walk_occurrences WHERE placement_ordinal=0",
                "INSERT INTO rust_resolution_unit_summary_walk_occurrences VALUES(1,0,0,NULL,'src/lib.rs',1,'root',NULL)",
                "zero parent placements cannot close",
            ),
            (
                "UPDATE source_rust_declaration_properties SET cfg_condition='atom my_flag'",
                "UPDATE source_rust_declaration_properties SET cfg_condition='atom unix'",
                "unknown declaration activation",
            ),
            (
                "UPDATE rust_resolution_unit_summary_walk_rows SET attachment='no_manifest' WHERE walk_ordinal=1",
                "UPDATE rust_resolution_unit_summary_walk_rows SET attachment='complete' WHERE walk_ordinal=1",
                "no child facts",
            ),
            (
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET activation=-1 WHERE placement_ordinal=1",
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET activation=1 WHERE placement_ordinal=1",
                "unknown occurrence activation",
            ),
            (
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET source_site_surface_ordinal=100 WHERE placement_ordinal=1",
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET source_site_surface_ordinal=99 WHERE placement_ordinal=1",
                "child through another declaration",
            ),
            (
                "INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'crate::x','duplicate_placement',NULL)",
                "DELETE FROM rust_resolution_unit_summary_gaps",
                "duplicate candidates",
            ),
            (
                "INSERT INTO rust_resolution_unit_summary_walk_rows VALUES(1,7,'inline','crate::inner','complete',0,'blob',''); INSERT INTO rust_resolution_unit_summary_walk_occurrences VALUES(1,7,7,0,'src/lib.rs',1,'module_declaration',101); UPDATE rust_resolution_unit_summary_walk_occurrences SET parent_placement_ordinal=7 WHERE placement_ordinal=1",
                "UPDATE rust_resolution_unit_summary_walk_occurrences SET parent_placement_ordinal=0 WHERE placement_ordinal=1; DELETE FROM rust_resolution_unit_summary_walk_occurrences WHERE placement_ordinal=7; DELETE FROM rust_resolution_unit_summary_walk_rows WHERE walk_ordinal=7",
                "declaration inside active inline module stays open",
            ),
            (
                "DELETE FROM selected_rust_container_placements",
                "INSERT INTO selected_rust_container_placements VALUES(1,NULL,1,'crate::x',2)",
                "overlay invalidated child placement",
            ),
            (
                "UPDATE rust_resolution_unit_summary_walk_rows SET depth_capped=1 WHERE walk_ordinal=1",
                "UPDATE rust_resolution_unit_summary_walk_rows SET depth_capped=0 WHERE walk_ordinal=1",
                "depth cap",
            ),
            (
                "INSERT INTO rust_resolution_unit_summary_walk_occurrences VALUES(1,2,0,NULL,'src/lib.rs',1,'root',NULL)",
                "DELETE FROM rust_resolution_unit_summary_walk_occurrences WHERE placement_ordinal=2",
                "every parent placement needs its own child",
            ),
        ] {
            conn.execute_batch(change).unwrap();
            assert!(!placed(), "{reason}");
            conn.execute_batch(restore).unwrap();
            assert!(placed(), "restored after {reason}");
        }
        conn.execute_batch(
            "UPDATE source_rust_declaration_properties SET cfg_condition='atom windows';",
        )
        .unwrap();
        conn.execute(
            "UPDATE source_rust_declaration_properties SET cfg_condition='atom feature = \"x\"'",
            [],
        )
        .unwrap();
        conn.execute("UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[\"bifrost_incomplete_features\"]'", []).unwrap();
        assert!(!closed(), "unknown inferred feature never closes");
        conn.execute(
            "UPDATE source_rust_declaration_properties SET cfg_condition='atom windows'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms=?1",
            [&described],
        )
        .unwrap();

        conn.execute("UPDATE resolution_gap_reasons SET origin=?1", [origin + 1])
            .unwrap();
        assert!(!closed(), "unrelated origin");
        conn.execute(
            "UPDATE resolution_gap_reasons SET origin=?1,site=11",
            [origin],
        )
        .unwrap();
        assert!(!closed(), "synthetic unbridged site");
        brokk_bifrost_analysis::analyzer::store::insert_selected_rust_summary_id_for_test(&conn, 2)
            .unwrap();
        // The existing inactive-macro arm uses the same membership rule.
        conn.execute("DELETE FROM resolution_gap_reasons", [])
            .unwrap();
        conn.execute(
            "INSERT INTO resolution_gap_reasons VALUES(1,11,?1,20)",
            [gap_origin_code(LoweringGapOrigin::Extracted(
                ResolutionGapKind::UnexpandedItemMacro,
            ))],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_rust_macro_inputs VALUES(1,'atom windows',11)",
            [],
        )
        .unwrap();
        assert!(closed(), "inactive macro input");
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[]' WHERE summary_id=2",
            [],
        )
        .unwrap();
        assert!(!closed(), "unknown macro membership");
        conn.execute("UPDATE rust_resolution_unit_summary_contexts SET cfg_atoms='[\"windows\"]' WHERE summary_id=2", []).unwrap();
        assert!(!closed(), "active macro membership");
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_contexts WHERE summary_id=2",
            [],
        )
        .unwrap();
        assert!(!closed(), "missing macro context");
        brokk_bifrost_store::analyzer::store::clear_selected_rust_units_for_test(&conn).unwrap();
        assert!(!closed(), "no macro membership");
    }

    #[test]
    fn macro_gated_import_reports_module_boundary() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let source = "macro_rules! allowed { ($($item:item)*) => { $( #[allow(dead_code)] $item )* }; }\nallowed! { pub mod undecided; }\nuse crate::undecided as Uncertain;\nfn caller() { Uncertain::missing(); }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='gaps'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .file("src/undecided.rs", "pub fn missing() {}")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let file = project.file("src/lib.rs");
        let start = source.find("missing()").unwrap();
        let result = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "missing".len()),
            }],
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert_eq!(result[0].0.status, brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete);
        assert!(
            result[0]
                .0
                .diagnostics
                .iter()
                .any(|reason| reason.kind == "UnsupportedMacroGeneratedModule"),
            "{result:#?}"
        );
    }

    #[test]
    fn residual_import_routes_seek_one_module_of_a_large_crate() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let mut source = String::from(
            "macro_rules! allowed { ($($item:item)*) => { $( #[allow(dead_code)] $item )* }; }\nallowed! { pub mod undecided; }\nmod definitions {\n",
        );
        for name in 0..8 {
            source.push_str(&format!("pub struct T{name} {{ field: i32 }}\n"));
        }
        source.push_str("pub fn value() {}\n}\n");
        for module in 0..12 {
            source.push_str(&format!("mod m{module} {{\n"));
            for name in 0..8 {
                source.push_str(&format!(
                    "use crate::definitions::T{name} as Alias{name};\n"
                ));
            }
            source.push_str("use crate::undecided as Uncertain;\nuse crate::definitions::value as Alias3;\nfn nested() { use crate::definitions::T7 as Alias3; }\n}\n");
        }
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='residual'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/undecided.rs", "pub fn item() {}")
            .file("src/lib.rs", &source)
            .file("src/main.rs", &source)
            .file("src/edited.rs", source.replace("Alias", "Renamed"))
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let (topology, blob, scope): (i64, i64, i64) = conn.query_row(
            "SELECT import.summary_id,member.blob_id,import.binder_scope FROM rust_resolution_unit_summary_import_routes import JOIN selected_rust_unit_summaries selected USING(summary_id) JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal) WHERE import.module_path='crate::m6' AND import.bound_name='Alias3' AND import.namespace='type' ORDER BY import.binder_scope,import.summary_id LIMIT 1", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
        let edited_blob: i64 = conn.query_row("SELECT blob.id FROM selected_workspace_file_versions AS file JOIN blobs AS blob ON blob.blob_oid=file.blob_oid AND blob.lang=file.lang WHERE file.rel_path='src/edited.rs'", [], |row| row.get(0)).unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            {
                let name = "rust_point_module_import_prefix_starts";
                for selected_blob in [blob, edited_blob] {
                    let mut pin = pinned_queries()
                        .into_iter()
                        .find(|pin| pin.name == name)
                        .unwrap();
                    pin.params = vec![
                        Value::Integer(topology),
                        Value::Text("crate::m6".into()),
                        Value::Integer(blob),
                        Value::Integer(scope),
                        Value::Text("Alias3".into()),
                    ];
                    if name == "rust_point_module_import_prefix_starts" {
                        pin.params.push(Value::Text("type".into()));
                    }
                    pin.params.push(Value::Integer(selected_blob));
                    if selected_blob != blob {
                        pin.params[4] = Value::Text("Renamed3".into());
                    }
                    let plan = explain_pin(&conn, &pin);
                    eprintln!("{state:?} {name}: {plan:?}");
                    assert!(
                        plan.iter().any(|step| step.contains("SEARCH unit USING ")
                            && step
                                .contains("selected_rust_unit_summaries_summary (summary_id=?)")),
                        "{state:?} {name}: {plan:?}"
                    );
                    assert!(
                        !plan.iter().any(|step| step.starts_with("SCAN unit")),
                        "{state:?} {name}: {plan:?}"
                    );
                    for bound in [
                        "summary_id=? AND module_path=? AND member_ordinal=? AND binder_scope=? AND namespace=? AND bound_name=?",
                        "summary_id=? AND module_path=? AND member_ordinal=? AND binder_scope=? AND namespace=?",
                    ] {
                        assert!(
                            plan.iter().any(|step| step.contains(&format!(
                                "rust_resolution_unit_summary_import_routes_module_scope ({bound})"
                            ))),
                            "{state:?} {name}: {plan:?}"
                        );
                    }
                    let run = |sql: &str| {
                        let mut statement = conn.prepare(sql).unwrap();
                        let mut rows = statement
                            .query(rusqlite::params_from_iter(&pin.params))
                            .unwrap();
                        let mut count = 0;
                        while rows.next().unwrap().is_some() {
                            count += 1;
                        }
                        drop(rows);
                        (
                            count,
                            statement.get_status(rusqlite::StatementStatus::VmStep),
                        )
                    };
                    let (count, steps) = run(&pin.sql);
                    if name == "rust_point_module_import_prefix_starts" {
                        for predicate in [
                            "unit.summary_id=?1",
                            "imports.binder_scope=?4",
                            if selected_blob == blob {
                                "imports.bound_name=?5"
                            } else {
                                "selected.bound_name=?5"
                            },
                            "imports.namespace=?6",
                        ] {
                            let mutant = pin.sql.replace(
                                predicate,
                                if predicate == "imports.namespace=?6" {
                                    "imports.namespace='wrong'"
                                } else {
                                    "1=1"
                                },
                            );
                            assert_ne!(
                                run(&mutant).0,
                                count,
                                "{state:?}: surviving mutation {predicate}"
                            );
                        }
                        let mutant = pin.sql.replace(
                            "imports.summary_id=unit.summary_id",
                            "imports.summary_id=-1",
                        );
                        assert_eq!(
                            run(&mutant).0,
                            0,
                            "{state:?}: wrong summary must lose the binding"
                        );
                    }
                    assert_eq!(count, 1, "{state:?} {name}");
                    // The member-first primary key cannot narrow module_path.
                    // This negative control must do work across the other eleven modules.
                    let wrong = pin.sql.replace("AS imports", "AS imports INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_import_routes_1");
                    let (_, wrong_steps) = run(&wrong);
                    assert!(
                        steps + 20 < wrong_steps,
                        "{state:?} {name}: indexed={steps}, primary={wrong_steps} VM steps"
                    );
                    eprintln!(
                        "{state:?} {name} selected={selected_blob}: rows={count}, indexed={steps}, primary={wrong_steps} VM steps"
                    );
                }
            }
        }
    }

    /// The workspace of the golden `rust-route-precedence/macro-use-prelude`, inline so the
    /// projected public tree can run it, plus `noise` unrelated crates that each re-export
    /// `codegen` (so the binding mirrors hold rows for more than a dozen units).
    fn macro_use_prelude_workspace(noise: usize) -> InlineTestProject {
        let members = format!(
            "[workspace]\nresolver=\"2\"\nmembers=[\"codegen\",\"disabled_codegen\",\"facade\",\"open_facade\",\"consumer\",\"open_consumer\"{}]\n",
            (0..noise)
                .map(|i| format!(",\"noise{i}\""))
                .collect::<String>()
        );
        let mut builder = InlineTestProject::new()
        .file(
            "Cargo.toml",
            &members,
        )
        .file(
            "codegen/Cargo.toml",
            "[package]\nname=\"codegen\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[lib]\nproc-macro=true\n",
        )
        .file(
            "codegen/src/lib.rs",
            "extern crate proc_macro;\n#[proc_macro]\npub fn routes(input: proc_macro::TokenStream) -> proc_macro::TokenStream { input }\n",
        )
        .file(
            "disabled_codegen/Cargo.toml",
            "[package]\nname=\"disabled_codegen\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[lib]\nproc-macro=true\n",
        )
        .file(
            "disabled_codegen/src/lib.rs",
            "extern crate proc_macro;\n#[proc_macro]\npub fn disabled_only(input: proc_macro::TokenStream) -> proc_macro::TokenStream { input }\n",
        )
        .file(
            "facade/Cargo.toml",
            "[package]\nname=\"facade\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\ncodegen={path=\"../codegen\"}\n",
        )
        .file("facade/src/lib.rs", "pub use codegen::*;\n")
        .file(
            "open_facade/Cargo.toml",
            "[package]\nname=\"open_facade\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\ndisabled_codegen={path=\"../disabled_codegen\"}\n",
        )
        .file("open_facade/src/lib.rs", "pub use disabled_codegen::*;\nunknown_provider_items!();\n")
        .file(
            "consumer/Cargo.toml",
            "[package]\nname=\"consumer\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nfacade={path=\"../facade\"}\nopen_facade={path=\"../open_facade\"}\n",
        )
        .file(
            "consumer/src/lib.rs",
            "#[macro_use]\nextern crate facade;\n#[cfg(any())]\n#[macro_use]\nextern crate open_facade;\npub mod nested;\n",
        )
        .file(
            "consumer/src/nested.rs",
            "pub fn run() {\n    routes!();\n    disabled_only!();\n    missing_macro!();\n}\n",
        )
        .file(
            "open_consumer/Cargo.toml",
            "[package]\nname=\"open_consumer\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\nopen_facade={path=\"../open_facade\"}\n",
        )
        .file(
            "open_consumer/src/lib.rs",
            "#[macro_use]\nextern crate open_facade;\n#[macro_export]\nmacro_rules! owned_macro { () => {} }\n",
        );
        for i in 0..noise {
            builder = builder
                .file(
                    format!("noise{i}/Cargo.toml"),
                    format!("[package]\nname=\"noise{i}\"\nversion=\"0.0.0\"\nedition=\"2021\"\n[dependencies]\ncodegen={{path=\"../codegen\"}}\n"),
                )
                .file(
                    format!("noise{i}/src/lib.rs"),
                    "pub use codegen::*;\n#[macro_export]\nmacro_rules! local_noise { () => {} }\n",
                );
        }
        builder
    }

    #[test]
    #[hardwon(
        "#5658: P3's published readers dropped #[macro_use] extern crate macros; the 41-state differential had no macro_use extern crate"
    )]
    fn published_macro_use_prelude_preserves_provider_completion_and_cfg_exclusion() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::{
            PUBLISHED_EXPORT, PUBLISHED_MACRO_PRELUDE, PUBLISHED_OPEN_INVENTORY,
        };
        use std::collections::BTreeSet;
        // The same workspace as the private rust-route-precedence/macro-use-prelude
        // golden, inline so that the projected public tree can run this test.
        let builder = macro_use_prelude_workspace(0).file(
            "open_facade/src/lib.rs",
            "pub use disabled_codegen::*; unknown_provider_items!(); pub mod valid { valid_provider_items!(); }",
        );
        let project = builder.build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",[]).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))",[]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .unwrap();
        let topology = |name: &str| {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        let consumer = topology("consumer");
        let open_consumer = topology("open_consumer");
        let provider = topology("open_facade");
        let parameters = |owner: i64, module: &str, namespace: &str, name: &str, requester: i64| {
            vec![
                Value::Integer(owner),
                Value::Text(module.into()),
                Value::Text(namespace.into()),
                Value::Text(name.into()),
                Value::Integer(requester),
                Value::Text(module.into()),
            ]
        };
        let details = |owner, module, name, requester| {
            conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(parameters(owner, module, "macro", name, requester)),
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let export_count = |owner, module, name, requester| {
            conn.prepare_cached(PUBLISHED_EXPORT)
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(parameters(owner, module, "macro", name, requester)),
                    |_| Ok(()),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .len()
        };
        let own_certificates:i64=conn.query_row("SELECT count(*) FROM rust_resolution_unit_summary_binding_owners owner JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle) WHERE owner.summary_id=?1 AND name.namespace='macro' AND name.name='missing_macro'",[open_consumer],|row|row.get(0)).unwrap();
        assert_eq!(
            own_certificates, 0,
            "provider completion fallback must be tested without an own certificate"
        );
        let provider_blockers:i64=conn.query_row("SELECT count(*) FROM rust_resolution_unit_summary_binding_owners owner JOIN rust_resolution_unit_summary_binding_blockers blocker USING(summary_id,owner_handle) WHERE owner.summary_id=?1 AND owner.module_path='crate' AND blocker.namespace='macro' AND blocker.name=''",[provider],|row|row.get(0)).unwrap();
        assert!(
            provider_blockers > 0,
            "fixture provider must publish owner-wide macro blockers"
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let provider_details = details(provider, "crate", "missing_macro", open_consumer);
            assert!(
                !provider_details.is_empty(),
                "open provider must have durable reason details"
            );
            assert_eq!(
                details(open_consumer, "crate", "missing_macro", open_consumer),
                provider_details,
                "requester must inherit the provider's exact durable reasons"
            );
            assert!(
                details(open_consumer, "crate", "owned_macro", open_consumer).is_empty(),
                "a complete own certificate shadows provider incompleteness"
            );
            assert_eq!(
                export_count(consumer, "crate::nested", "routes", consumer),
                1
            );
            assert_eq!(
                export_count(consumer, "crate::nested", "disabled_only", consumer),
                0,
                "disabled provider must supply no endpoint"
            );
            assert!(
                details(consumer, "crate::nested", "disabled_only", consumer).is_empty(),
                "disabled open provider must supply no open reason"
            );
            assert!(
                details(consumer, "crate::nested", "missing_macro", consumer).is_empty(),
                "unlisted name in the remaining closed provider is absent"
            );
            for namespace in ["type", "value"] {
                assert!(
                    !conn
                        .prepare_cached(PUBLISHED_MACRO_PRELUDE)
                        .unwrap()
                        .exists(rusqlite::params_from_iter(parameters(
                            consumer, "crate", namespace, "routes", consumer
                        )))
                        .unwrap()
                );
            }
            assert!(
                !conn
                    .prepare_cached(PUBLISHED_MACRO_PRELUDE)
                    .unwrap()
                    .exists(rusqlite::params_from_iter(parameters(
                        consumer, "crate", "macro", "routes", provider
                    )))
                    .unwrap(),
                "foreign topology cannot inherit the requester's prelude"
            );
            for (name, sql) in [
                ("macro_prelude", PUBLISHED_MACRO_PRELUDE),
                ("macro_export", PUBLISHED_EXPORT),
                ("macro_completion", PUBLISHED_OPEN_INVENTORY),
            ] {
                let pin = brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::PinnedQuery {
                    name: name.into(),
                    sql: sql.into(),
                    params: parameters(
                        open_consumer,
                        "crate",
                        "macro",
                        "missing_macro",
                        open_consumer,
                    ),
                };
                let plan = explain_pin(&conn, &pin);
                eprintln!("{state:?} {name}: {plan:?}");
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")),
                    "{state:?} {name}: {plan:?}"
                );
            }
            // Exercise the fused row format with a valid foreign selector,
            // then a stale multiplicity. The root reason class must survive;
            // independent ordinary obligations must survive the stale frame.
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("SAVEPOINT foreign_selector").unwrap();
            let insert_foreign = |module: &str| {
                conn.execute("WITH provider AS (
                SELECT unit.unit_key,blocker.reason,blocker.boundary,blocker.evidence_kind,count(*) AS occurrences
                FROM selected_rust_unit_summaries unit
                JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
                JOIN rust_resolution_unit_summary_binding_blockers blocker USING(summary_id,owner_handle)
                WHERE unit.summary_id=?1 AND owner.kind='module' AND owner.module_path=?3
                  AND blocker.namespace='macro' AND blocker.name=''
                GROUP BY unit.unit_key,blocker.reason,blocker.boundary,blocker.evidence_kind
                ORDER BY blocker.reason,blocker.boundary,blocker.evidence_kind LIMIT 1)
                INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,
                    evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
                    evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
                SELECT unit.summary_id,owner.owner_handle,'macro','',provider.reason,provider.boundary,
                    provider.unit_key,?3,provider.evidence_kind,
                    coalesce((SELECT max(blocker_ordinal)+1 FROM rust_resolution_unit_summary_binding_blockers b
                        WHERE b.summary_id=owner.summary_id AND b.owner_handle=owner.owner_handle AND b.namespace='macro' AND b.name=''),0),
                    'foreign',provider.reason,'','macro',provider.occurrences
                FROM selected_rust_unit_summaries unit
                JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id) CROSS JOIN provider
                WHERE unit.summary_id=?2 AND owner.kind='module' AND owner.module_path='crate'",
                rusqlite::params![provider,open_consumer,module]).unwrap()
            };
            assert_eq!(
                insert_foreign("crate"),
                1,
                "fixture has a selected foreign blocker root"
            );
            assert_eq!(
                details(open_consumer, "crate", "missing_macro", open_consumer),
                provider_details
            );
            assert_eq!(
                insert_foreign("crate::valid"),
                1,
                "independent current selector"
            );
            conn.execute("UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_occurrences=evidence_occurrences+1
                WHERE evidence_form='foreign' AND evidence_module_path='crate' AND summary_id=(SELECT summary_id FROM selected_rust_unit_summaries WHERE summary_id=?1)",
                [open_consumer]).unwrap();
            let projected = conn
                .prepare_cached(PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(parameters(
                        open_consumer,
                        "crate",
                        "macro",
                        "missing_macro",
                        open_consumer,
                    )),
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                projected.iter().any(|row| row.0.is_some()),
                "ordinary obligations survive stale selectors: {projected:?}"
            );
            assert!(
                projected.iter().any(|row| row.1.is_some()),
                "missing count refusal: {projected:?}"
            );
            assert_eq!(
                projected.iter().filter(|row| row.2.is_some()).count(),
                1,
                "a current foreign selector must not acquire an unanchored stale obligation: {projected:?}"
            );
            assert!(
                projected
                    .iter()
                    .filter_map(|row| row.0.as_ref())
                    .any(|detail| detail.contains("crate::valid")),
                "the valid invocation keeps its real inventory evidence: {projected:?}"
            );
            let expected_causes=conn.prepare("SELECT b.reason,b.boundary FROM rust_resolution_unit_summary_binding_blockers b
                JOIN selected_rust_unit_summaries unit USING(summary_id) WHERE unit.summary_id=?1 AND b.evidence_form='foreign' AND b.evidence_module_path='crate'").unwrap()
                .query_map([open_consumer],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).unwrap().collect::<rusqlite::Result<BTreeSet<_>>>().unwrap();
            let causes = projected
                .iter()
                .filter_map(|row| row.2.as_ref())
                .map(|cause| {
                    let value: serde_json::Value = serde_json::from_str(cause).unwrap();
                    (
                        value["evidence"][0]["reason"].as_str().unwrap().to_owned(),
                        value["evidence"][0]["boundary"]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                    )
                })
                .collect::<BTreeSet<_>>();
            assert_eq!(
                causes, expected_causes,
                "original incomplete cause classes survive a stale count"
            );
            conn.execute_batch("ROLLBACK TO foreign_selector; RELEASE foreign_selector")
                .unwrap();
        }
    }

    /// The published own-binding readers (`rust_crate_published_*.sql`) read the unit-summary
    /// mirrors `rust_resolution_unit_summary_binding_*` of the selected unit. Each statement must
    /// seek one unit's rows by the keyed indexes, however many units are selected: 14 here, in
    /// both planner-statistics states, with controls that show the assertions can fail.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 moved the published binding readers; a scan of selected units or of a unit's alternatives must not return"
    )]
    fn published_binding_readers_seek_one_units_mirror_rows_among_many_units() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let project = macro_use_prelude_workspace(12).build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let selected: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_rust_unit_summaries",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            selected >= 14,
            "fixture must select 12 noise units and the macro-use workspace: {selected}"
        );
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))",[]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let topology = |name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let consumer = topology("consumer");
        let open_consumer = topology("open_consumer");
        let facade = topology("facade");
        let int = Value::Integer;
        let text = |value: &str| Value::Text(value.to_owned());
        // (pin, parameters, rows the statement must return, indexes its plan must show)
        let cases: Vec<(&str, Vec<Value>, bool, Vec<&str>)> = vec![
            (
                "rust_published_export",
                vec![
                    int(consumer),
                    text("crate::nested"),
                    text("macro"),
                    text("routes"),
                    int(consumer),
                    text("crate::nested"),
                ],
                true,
                vec![
                    "rust_summary_module_owner",
                    "rust_summary_alternatives_owner",
                ],
            ),
            (
                "rust_published_open_inventory",
                vec![
                    int(open_consumer),
                    text("crate"),
                    text("macro"),
                    text("missing_macro"),
                    int(open_consumer),
                    text("crate"),
                ],
                true,
                vec![
                    "rust_summary_module_owner",
                    "rust_summary_alternatives_owner",
                ],
            ),
            (
                "rust_published_binding_exact",
                vec![
                    int(facade),
                    text("crate"),
                    text("macro"),
                    text("routes"),
                    int(facade),
                    text("crate"),
                ],
                true,
                vec![
                    "rust_summary_module_owner (summary_id=? AND module_path=?)",
                    "rust_summary_alternatives_owner",
                ],
            ),
            (
                "rust_published_macro_prelude",
                vec![
                    int(consumer),
                    text("crate"),
                    text("macro"),
                    text("routes"),
                    int(consumer),
                    text("crate"),
                ],
                true,
                vec!["rust_summary_module_owner (summary_id=? AND module_path=?)"],
            ),
            (
                "rust_published_root_reexport",
                vec![
                    int(consumer),
                    text("crate"),
                    text("macro"),
                    text("routes"),
                    int(consumer),
                    text("crate"),
                ],
                false,
                vec![
                    "rust_summary_module_owner",
                    "rust_summary_alternatives_owner",
                ],
            ),
            (
                "rust_published_module_prefix",
                vec![
                    int(consumer),
                    text("crate"),
                    text("macro"),
                    text("routes"),
                    int(consumer),
                    text("crate"),
                ],
                false,
                vec![
                    "rust_summary_module_owner",
                    "rust_summary_alternatives_owner",
                ],
            ),
        ];
        let scans_and_plan = |conn: &rusqlite::Connection, sql: &str, params: &[Value]| {
            let mut statement = conn.prepare(sql).unwrap();
            let rows = statement
                .query_map(rusqlite::params_from_iter(params.iter()), |_| Ok(()))
                .unwrap()
                .count();
            let scans = statement.get_status(rusqlite::StatementStatus::FullscanStep);
            let plan = explain_pin(
                conn,
                &brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::PinnedQuery {
                    name: "m3f2".into(),
                    sql: sql.into(),
                    params: params.to_vec(),
                },
            );
            (rows, scans, plan)
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, params, returns_rows, indexes) in &cases {
                let pin = pinned(name);
                let (rows, scans, plan) = scans_and_plan(&conn, &pin.sql, params);
                eprintln!("{state:?} {name}: rows={rows} fullscan_steps={scans} {plan:?}");
                assert!(
                    !returns_rows || rows > 0,
                    "{state:?} {name}: the fixture must make the reader answer"
                );
                assert!(
                    scans < 12,
                    "{state:?} {name}: scans over {selected} selected units: fullscan_steps={scans} {plan:?}"
                );
                for index in indexes {
                    assert!(
                        plan.iter()
                            .any(|step| step.contains("SEARCH") && step.contains(index)),
                        "{state:?} {name}: no keyed search of {index}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")
                        && !(step.starts_with("SCAN")
                            && step.contains("rust_resolution_unit_summary_binding_"))
                        && step != "SEARCH owner USING PRIMARY KEY (summary_id=?)"
                        && !(step.starts_with("SEARCH alternative USING PRIMARY KEY")
                            || step.starts_with("SEARCH rust_resolution_unit_summary_binding_alternatives USING PRIMARY KEY"))),
                    "{state:?} {name}: {plan:?}"
                );
            }
            // Controls: the same assertions fail when the keyed access is removed.
            let export = pinned("rust_published_export");
            let params = &cases[0].1;
            let unkeyed = export
                .sql
                .replace("unit.summary_id=?1", "unit.summary_id+0=?1");
            assert_ne!(unkeyed, export.sql);
            let (_, scans, _) = scans_and_plan(&conn, &unkeyed, params);
            assert!(
                scans >= 12,
                "{state:?}: scanning selected units must show fullscan_steps>=12, got {scans}"
            );
            // Make the owner-handle predicate unindexable as well: the selected-summary
            // locator can let SQLite choose the owner index without its hint.
            if matches!(state, PlannerStatisticsState::Absent) {
                let pk_only = export
                    .sql
                    .replace("INDEXED BY rust_summary_alternatives_owner", "NOT INDEXED")
                    .replace(
                        "alternative.owner_handle=owner.owner_handle",
                        "alternative.owner_handle+0=owner.owner_handle",
                    );
                assert_ne!(pk_only, export.sql);
                let (_, _, plan) = scans_and_plan(&conn, &pk_only, params);
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH alternative USING ")
                            && step.ends_with("(summary_id=?)")),
                    "{state:?}: without the owner-handle seek the alternatives are sought by summary only: {plan:?}"
                );
            }
        }
    }

    /// The published readers answer from the unit-summary mirrors, not from the topology rows
    /// they replaced: every case below changes only mirror rows (inside a savepoint) so that
    /// mirror and topology disagree, and the answer must follow the mirror. A selected-set
    /// change must also change the answer: the selected-unit join is the currency guard until M4.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 moved the published binding readers off rust_crate_binding_*; the topology rows must not answer"
    )]
    fn published_binding_readers_follow_the_summary_mirrors_and_the_selected_set() {
        let project = macro_use_prelude_workspace(0).build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))", []).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let topology = |name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let (consumer, open_consumer, facade, open_facade) = (
            topology("consumer"),
            topology("open_consumer"),
            topology("facade"),
            topology("open_facade"),
        );
        let int = Value::Integer;
        let text = |value: &str| Value::Text(value.to_owned());
        let answer = |name: &str, params: &[Value]| -> Vec<Vec<Value>> {
            let sql = pinned(name).sql;
            let mut statement = conn.prepare(&sql).unwrap();
            let width = statement.column_count();
            statement
                .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                    (0..width)
                        .map(|column| row.get::<_, Value>(column))
                        .collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let summary_of = |topology: i64| -> i64 {
            conn.query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries WHERE summary_id=?1",
                [topology],
                |row| row.get(0),
            )
            .unwrap()
        };
        let exact = [
            int(facade),
            text("crate"),
            text("macro"),
            text("routes"),
            int(facade),
            text("crate"),
        ];
        let inventory = [
            int(open_consumer),
            text("crate"),
            text("macro"),
            text("missing_macro"),
            int(open_consumer),
            text("crate"),
        ];
        let prelude = [
            int(consumer),
            text("crate"),
            text("macro"),
            text("routes"),
            int(consumer),
            text("crate"),
        ];
        let export = [
            int(consumer),
            text("crate::nested"),
            text("macro"),
            text("routes"),
            int(consumer),
            text("crate::nested"),
        ];
        let base_exact = answer("rust_published_binding_exact", &exact);
        let base_inventory = answer("rust_published_open_inventory", &inventory);
        let base_prelude = answer("rust_published_macro_prelude", &prelude);
        let base_export = answer("rust_published_export", &export);
        assert!(
            base_exact.len() >= 2
                && base_exact.iter().any(|row| row[1] != Value::Null)
                && !base_inventory.is_empty()
                && !base_prelude.is_empty()
                && !base_export.is_empty(),
            "non-vacuous baseline: {base_exact:?} {base_inventory:?} {base_prelude:?} {base_export:?}"
        );
        let mutate = |statement: &str, parameter: i64| {
            conn.execute_batch("SAVEPOINT mirror_mutation").unwrap();
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
            let changed = conn.execute(statement, [parameter]).unwrap();
            assert!(changed > 0, "mutation changed no mirror row: {statement}");
        };
        let restore = || {
            conn.execute_batch("ROLLBACK TO mirror_mutation; RELEASE mirror_mutation")
                .unwrap()
        };

        // Certificate completeness comes from the mirror's names.
        mutate(
            "UPDATE rust_resolution_unit_summary_binding_names SET complete=1-complete WHERE summary_id=?1",
            summary_of(facade),
        );
        let flipped = answer("rust_published_binding_exact", &exact);
        assert_ne!(
            flipped, base_exact,
            "complete flag must come from the mirror"
        );
        assert_eq!(flipped.len(), base_exact.len());
        restore();
        // Endpoints come from the mirror's alternatives.
        mutate(
            "DELETE FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=?1",
            summary_of(facade),
        );
        assert!(
            answer("rust_published_binding_exact", &exact)
                .iter()
                .all(|row| row[1] == Value::Null),
            "endpoints must come from the mirror"
        );
        assert!(
            answer("rust_published_export", &export).len() < base_export.len(),
            "exports reached through the facade glob must follow the mirror alternatives"
        );
        restore();
        // Open reasons come from the mirror's blockers.
        mutate(
            "DELETE FROM rust_resolution_unit_summary_binding_blockers WHERE summary_id=?1",
            summary_of(open_facade),
        );
        assert_ne!(
            answer("rust_published_open_inventory", &inventory),
            base_inventory,
            "open reasons must come from the mirror blockers"
        );
        restore();
        // The inherited macro-use prelude comes from the provider's mirror owners.
        mutate(
            "DELETE FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=?1 AND module_path='crate'",
            summary_of(facade),
        );
        assert!(
            answer("rust_published_macro_prelude", &prelude).is_empty(),
            "prelude owners must come from the mirror"
        );
        restore();
        // Currency: a unit that leaves the selected set publishes nothing.
        conn.execute_batch("SAVEPOINT selection").unwrap();
        assert_eq!(
            brokk_bifrost_store::analyzer::store::drop_selected_rust_unit_for_test(&conn, facade)
                .unwrap(),
            1
        );
        assert!(
            answer("rust_published_binding_exact", &exact).is_empty(),
            "an unselected topology must publish no binding rows"
        );
        conn.execute_batch("ROLLBACK TO selection; RELEASE selection")
            .unwrap();
        assert_eq!(answer("rust_published_binding_exact", &exact), base_exact);
        assert_eq!(
            answer("rust_published_open_inventory", &inventory),
            base_inventory
        );
        assert_eq!(
            answer("rust_published_macro_prelude", &prelude),
            base_prelude
        );
        assert_eq!(answer("rust_published_export", &export), base_export);
    }

    /// A binding alternative names its target by unit, module and name. When one name has
    /// alternatives in two modules, the reader must return every endpoint for the caller to
    /// treat as ambiguous, never the first it finds.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 name-form binding alternatives must not collapse to the first match"
    )]
    fn one_name_with_two_binding_alternatives_returns_every_endpoint() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='amb'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "mod a;\nmod b;\npub use a::item;\npub use b::item;\n",
            )
            .file("src/a.rs", "pub fn item() {}\n")
            .file("src/b.rs", "pub fn item() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let topology: i64 = conn
            .query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name='amb'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let mut endpoints: Vec<String> = conn
            .prepare(&pinned("rust_published_binding_exact").sql)
            .unwrap()
            .query_map(
                rusqlite::params![topology, "crate", "value", "item", topology, "crate"],
                |row| row.get::<_, Option<String>>(2),
            )
            .unwrap()
            .filter_map(|row| row.unwrap())
            .collect();
        endpoints.sort();
        assert_eq!(endpoints, ["crate::a", "crate::b"].map(String::from));
    }

    /// A macro looked up from a nested module also sees the crate root's textual-scope macro
    /// bindings, but only for a request from inside the same crate.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 mutation matrix: the crate-root macro fallback of the published binding reader had no test"
    )]
    fn a_nested_module_macro_lookup_falls_back_to_the_crate_roots_bindings_for_its_own_crate_only()
    {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_EXPORT;
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nresolver=\"2\"\nmembers=[\"dep\",\"app\"]\n")
            .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.0.0'\nedition='2021'\n")
            .file("dep/src/lib.rs", "#[macro_export]\nmacro_rules! shared_macro { () => {} }\n")
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.0.0'\nedition='2021'\n[dependencies]\ndep={path=\"../dep\"}\n")
            .file("app/src/lib.rs", "pub use dep::shared_macro;\npub mod nested;\n")
            .file("app/src/nested.rs", "pub fn run() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))", []).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let topology = |name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let (app, dep) = (topology("app"), topology("dep"));
        let rows = |namespace: &str, requester: i64, requester_path: &str| -> usize {
            conn.prepare_cached(PUBLISHED_EXPORT)
                .unwrap()
                .query_map(
                    rusqlite::params![
                        app,
                        "crate::nested",
                        namespace,
                        "shared_macro",
                        requester,
                        requester_path
                    ],
                    |_| Ok(()),
                )
                .unwrap()
                .count()
        };
        assert_eq!(
            rows("macro", app, "crate::nested"),
            1,
            "own crate sees the root binding"
        );
        assert_eq!(
            rows("type", app, "crate::nested"),
            0,
            "the fallback is macro-only"
        );
        assert_eq!(
            rows("macro", dep, "crate"),
            0,
            "another crate does not inherit the root's textual scope"
        );
    }

    /// The published readers' answers over the macro-use prelude workspace, for every crate,
    /// module, namespace and name of interest: row counts of the open inventory, the export
    /// and the exact lookup (cells where all three are zero are omitted). Pins the namespace,
    /// name, completeness and owner predicates of the inventory and prelude statements.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 mutation matrix: inventory and prelude predicates of the published binding readers had no test"
    )]
    fn published_readers_answer_the_macro_use_prelude_grid() {
        let project = macro_use_prelude_workspace(0).build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))", []).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let mut cells = Vec::new();
        for krate in ["consumer", "open_consumer", "facade", "open_facade"] {
            let t: i64 = conn
                .query_row(
                    "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                    [krate],
                    |r| r.get(0),
                )
                .unwrap();
            for module in ["crate", "crate::nested"] {
                for ns in ["type", "value", "macro"] {
                    for name in [
                        "missing_macro",
                        "routes",
                        "owned_macro",
                        "disabled_only",
                        "unknown",
                    ] {
                        let count = |q: &str| {
                            conn.prepare(&pinned(q).sql)
                                .unwrap()
                                .query_map(
                                    rusqlite::params![t, module, ns, name, t, module],
                                    |_| Ok(()),
                                )
                                .unwrap()
                                .count()
                        };
                        let (inv, exp, ex) = (
                            count("rust_published_open_inventory"),
                            count("rust_published_export"),
                            count("rust_published_binding_exact"),
                        );
                        if inv + exp + ex > 0 {
                            cells.push(format!(
                                "{krate} {module} {ns} {name}: inv={inv} export={exp} exact={ex}"
                            ));
                        }
                    }
                }
            }
        }
        let expected: &[&str] = &[
            "consumer crate macro routes: inv=0 export=1 exact=0",
            "consumer crate::nested macro routes: inv=0 export=1 exact=0",
            "open_consumer crate macro missing_macro: inv=1 export=0 exact=0",
            "open_consumer crate macro routes: inv=1 export=0 exact=0",
            "open_consumer crate macro owned_macro: inv=0 export=1 exact=2",
            "open_consumer crate macro disabled_only: inv=2 export=1 exact=0",
            "open_consumer crate macro unknown: inv=1 export=0 exact=0",
            "open_consumer crate::nested macro missing_macro: inv=1 export=0 exact=0",
            "open_consumer crate::nested macro routes: inv=1 export=0 exact=0",
            "open_consumer crate::nested macro owned_macro: inv=0 export=1 exact=0",
            "open_consumer crate::nested macro disabled_only: inv=2 export=1 exact=0",
            "open_consumer crate::nested macro unknown: inv=1 export=0 exact=0",
            "facade crate value routes: inv=0 export=1 exact=2",
            "facade crate macro routes: inv=0 export=1 exact=2",
            "facade crate::nested macro routes: inv=0 export=1 exact=0",
            "open_facade crate type missing_macro: inv=1 export=0 exact=0",
            "open_facade crate type routes: inv=1 export=0 exact=0",
            "open_facade crate type owned_macro: inv=1 export=0 exact=0",
            "open_facade crate type disabled_only: inv=1 export=0 exact=0",
            "open_facade crate type unknown: inv=1 export=0 exact=0",
            "open_facade crate value missing_macro: inv=1 export=0 exact=0",
            "open_facade crate value routes: inv=1 export=0 exact=0",
            "open_facade crate value owned_macro: inv=1 export=0 exact=0",
            "open_facade crate value disabled_only: inv=2 export=1 exact=2",
            "open_facade crate value unknown: inv=1 export=0 exact=0",
            "open_facade crate macro missing_macro: inv=1 export=0 exact=0",
            "open_facade crate macro routes: inv=1 export=0 exact=0",
            "open_facade crate macro owned_macro: inv=1 export=0 exact=0",
            "open_facade crate macro disabled_only: inv=2 export=1 exact=2",
            "open_facade crate macro unknown: inv=1 export=0 exact=0",
            "open_facade crate::nested macro missing_macro: inv=1 export=0 exact=0",
            "open_facade crate::nested macro routes: inv=1 export=0 exact=0",
            "open_facade crate::nested macro owned_macro: inv=1 export=0 exact=0",
            "open_facade crate::nested macro disabled_only: inv=2 export=1 exact=0",
            "open_facade crate::nested macro unknown: inv=1 export=0 exact=0",
        ];
        assert_eq!(cells, expected);
    }

    /// The access predicate and the (namespace, name) joins of the published binding reader.
    /// One crate binds names with every visibility; a second crate is a foreign requester.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 mutation matrix: visibility, namespace and name predicates of the published binding reader had no test"
    )]
    fn published_binding_access_and_certificate_joins_select_one_name() {
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nresolver=\"2\"\nmembers=[\"dep\",\"app\"]\n")
            .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.0.0'\nedition='2021'\n")
            .file("dep/src/lib.rs", "pub fn nothing() {}\n")
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.0.0'\nedition='2021'\n")
            .file(
                "app/src/lib.rs",
                "mod a;\npub mod inner;\npub mod other;\npub use a::item;\npub use a::second;\npub(crate) use a::crate_vis;\nuse a::private_vis;\n",
            )
            .file(
                "app/src/a.rs",
                "pub mod item {}\npub fn item() {}\npub fn second() {}\npub fn crate_vis() {}\npub fn private_vis() {}\n",
            )
            .file("app/src/inner.rs", "mod deep;\n")
            .file("app/src/inner/deep.rs", "pub(super) use crate::a::second as restricted_vis;\n")
            .file("app/src/other.rs", "pub fn run() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let topology = |name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let (app, dep) = (topology("app"), topology("dep"));
        let summary: i64 = conn
            .query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries WHERE summary_id=?1",
                [app],
                |row| row.get(0),
            )
            .unwrap();
        // (complete, endpoint module path) rows of one exact lookup.
        let exact = |module: &str,
                     namespace: &str,
                     name: &str,
                     requester: i64,
                     requester_path: &str|
         -> Vec<(bool, Option<String>)> {
            let mut rows = conn
                .prepare(&pinned("rust_published_binding_exact").sql)
                .unwrap()
                .query_map(
                    rusqlite::params![app, module, namespace, name, requester, requester_path],
                    |row| Ok((row.get::<_, bool>(0)?, row.get::<_, Option<String>>(2)?)),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort();
            rows
        };
        let endpoint = |module: &str, name: &str, requester: i64, requester_path: &str| -> usize {
            exact(module, "value", name, requester, requester_path)
                .iter()
                .filter(|row| row.1.is_some())
                .count()
        };
        // Crate-visible: the same crate, any module; never another crate.
        assert_eq!(endpoint("crate", "crate_vis", app, "crate::other"), 1);
        assert_eq!(endpoint("crate", "crate_vis", dep, "crate"), 0);
        // Private: the declaring module and its descendants only.
        assert_eq!(endpoint("crate", "private_vis", app, "crate"), 1);
        assert_eq!(endpoint("crate", "private_vis", app, "crate::other"), 1);
        assert_eq!(endpoint("crate", "private_vis", dep, "crate"), 0);
        assert_eq!(
            endpoint(
                "crate::inner::deep",
                "restricted_vis",
                app,
                "crate::inner::deep"
            ),
            1
        );
        // Restricted to the parent module `crate::inner`: it and its descendants, not a sibling.
        assert_eq!(
            endpoint("crate::inner::deep", "restricted_vis", app, "crate::inner"),
            1
        );
        assert_eq!(
            endpoint("crate::inner::deep", "restricted_vis", app, "crate::other"),
            0
        );
        // Public: every requester.
        assert_eq!(endpoint("crate", "second", dep, "crate"), 1);

        // Namespace and name selection: a certificate of another name or namespace must not answer.
        let base_type_second = exact("crate", "type", "second", app, "crate");
        assert!(
            base_type_second.iter().all(|row| row.1.is_none()),
            "`second` has no type endpoint: {base_type_second:?}"
        );
        assert!(exact("crate", "value", "absent", app, "crate").is_empty());
        let base_value = exact("crate", "value", "item", app, "crate");
        let base_second = exact("crate", "value", "second", app, "crate");
        assert!(
            base_value.len() == 2 && base_second.len() == 2,
            "{base_value:?} {base_second:?}"
        );
        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        for (flip, flip_namespace) in [("second", "value"), ("item", "type")] {
            conn.execute_batch("SAVEPOINT certificate").unwrap();
            let changed = conn
                .execute(
                    "UPDATE rust_resolution_unit_summary_binding_names SET complete=1-complete WHERE summary_id=?1 AND name=?2 AND namespace=?3 AND owner_handle IN (SELECT owner_handle FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=?1 AND module_path='crate')",
                    rusqlite::params![summary, flip, flip_namespace],
                )
                .unwrap();
            assert_eq!(changed, 1);
            // The other name, and the same name in the other namespace, keep their own flag.
            assert_eq!(
                exact("crate", "value", "item", app, "crate"),
                base_value,
                "flipped {flip_namespace} {flip}"
            );
            if flip == "second" {
                assert_eq!(
                    exact("crate", "type", "second", app, "crate"),
                    base_type_second
                );
            }
            if flip == "item" {
                assert_eq!(exact("crate", "value", "second", app, "crate"), base_second);
            }
            conn.execute_batch("ROLLBACK TO certificate; RELEASE certificate")
                .unwrap();
        }
    }

    #[test]
    #[hardwon(
        "#14160: a routed cfg blocker needs the originating inventory decision across local globs"
    )]
    fn rust_binding_inventory_glob_lookup_refuses_absence() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        const SOURCE: &str = "pub fn probe() { provider::facade::maybe(); }";
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['provider','app']\nresolver='2'\n")
            .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
            .file("provider/src/lib.rs", "pub mod upstream { #[cfg(unknown_flag)] pub fn maybe() {} }\nmod forward { pub use crate::upstream::*; }\npub mod facade { pub use crate::forward::*; }")
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
            .file("app/src/lib.rs", "pub fn probe() {}")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.store().unwrap().as_ref(),
            );
            let conn = store.conn.lock().unwrap();
            let origin: String = conn
                .query_row(
                    "SELECT json_array(d.mirror_subject,d.source_module_path,m.rel_path,b.inventory_decision_count)
                     FROM rust_resolution_unit_summary_contexts context
                     JOIN resolution_unit_summary_versions version USING(summary_id)
                     JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id)
                     JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
                     JOIN rust_summary_inventory_blocker_links l
                       USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                     JOIN rust_summary_inventory_decisions d USING(summary_id,decision_id)
                     JOIN resolution_unit_summary_members m
                       ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                     WHERE context.crate_name='provider' AND context.target_kind='lib' AND version.valid_until IS NULL
                       AND o.module_path='crate::facade' AND o.kind='module'
                       AND b.namespace='value' AND b.name='maybe'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                origin,
                r#"["crate::upstream::maybe","crate::upstream","provider/src/lib.rs",1]"#
            );
        }
        let file = project.file("app/src/lib.rs");
        file.write(SOURCE).unwrap();
        let analyzer = analyzer.update(&std::collections::BTreeSet::from([file.clone()]));
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let start = SOURCE.find("maybe").unwrap();
        let result = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "maybe".len()),
            }],
            file,
            std::sync::Arc::<str>::from(SOURCE),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let answer = &result[0].0;
        assert_eq!(
            answer.status,
            DefinitionLookupStatus::Incomplete,
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14160: expanding a cfg-unknown module gap hid the namespace of a same-named function"
    )]
    fn cfg_unknown_module_opens_only_the_type_inventory() {
        use brokk_bifrost_analysis::analyzer::{WorkspaceAnalyzer, tree_sitter_analyzer};
        use brokk_bifrost_store::analyzer::store::{
            ensure_revisioned_workspace_views, fill_selected_rust_units,
            planner_statistics::pinned_plans::prepare_pin_context,
            rust_crates::register_point_export_functions,
        };

        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='inventory'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "#[cfg(unknown_flag)] pub mod dormant;\npub fn dormant() {}\n",
            )
            .file("src/dormant.rs", "pub fn inside() {}")
            .build();
        let context =
            tree_sitter_analyzer::ephemeral_store_context(project.project_dyn().as_ref()).unwrap();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        register_point_export_functions(&conn).unwrap();
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        fill_selected_rust_units(&conn).unwrap();
        let summary: i64 = conn
            .query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let inventory = pinned("rust_published_open_inventory");
        let gaps = |namespace: &str| {
            conn.prepare_cached(&inventory.sql)
                .unwrap()
                .query_map(
                    rusqlite::params![summary, "crate", namespace, "dormant", summary, "crate"],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(gaps("value").is_empty());
        assert!(gaps("macro").is_empty());
        let type_gaps = gaps("type")
            .iter()
            .map(|gap| serde_json::from_str::<serde_json::Value>(gap).unwrap())
            .collect::<Vec<_>>();
        let evidence = type_gaps
            .iter()
            .flat_map(|gap| gap["evidence"].as_array().unwrap())
            .collect::<Vec<_>>();
        assert!(
            evidence.iter().all(|gap| gap["namespace"] == "type"),
            "{type_gaps:?}"
        );
        assert!(
            evidence
                .iter()
                .any(|gap| gap["path"] == "src/dormant.rs" && gap["activation"] == -1),
            "{type_gaps:?}"
        );
        assert!(
            evidence
                .iter()
                .any(|gap| gap["reason"] == "UnknownActivation"
                    && gap["cfg_condition"] == "atom unknown_flag"),
            "{type_gaps:?}"
        );

        let exact = pinned("rust_published_binding_exact");
        let bindings = |namespace: &str| {
            conn.prepare_cached(&exact.sql)
                .unwrap()
                .query_map(
                    rusqlite::params![summary, "crate", namespace, "dormant", summary, "crate"],
                    |row| Ok((row.get::<_, bool>(0)?, row.get::<_, Option<String>>(3)?)),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        // The only Value endpoint is the function declared in the root.
        assert_eq!(
            bindings("value"),
            [(true, None), (true, Some("dormant".into()))]
        );
        assert!(
            bindings("macro")
                .iter()
                .all(|(complete, target)| *complete && target.is_none())
        );
    }

    #[test]
    #[hardwon(
        "#14160: a rehomed cfg-unknown macro crossed a crate-visible glob into an external lookup"
    )]
    fn conditional_macro_export_keeps_the_facade_glob_visibility() {
        use brokk_bifrost_analysis::analyzer::{WorkspaceAnalyzer, tree_sitter_analyzer};
        use brokk_bifrost_store::analyzer::store::{
            ensure_revisioned_workspace_views, fill_selected_rust_units,
            planner_statistics::pinned_plans::prepare_pin_context,
            rust_crates::register_point_export_functions,
        };

        let project = cfg_definition_project(
            r"
            mod inner {
                #[cfg(unknown_flag)]
                #[macro_export]
                macro_rules! foo { () => {}; }
            }
            pub mod facade {
                pub(crate) use crate::*;
            }
            #[cfg(unknown_flag)]
            pub fn conditional_one() {}
            #[cfg(unknown_flag)]
            pub fn conditional_two() {}
            ",
        );
        project
            .file("app/src/lib.rs")
            .write("pub use provider::*; pub mod restricted { pub use provider::facade::*; }")
            .unwrap();
        let context =
            tree_sitter_analyzer::ephemeral_store_context(project.project_dyn().as_ref()).unwrap();
        let poison = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            context.store.as_ref(),
        )
        .enable_rust_foreign_gap_poison_for_test();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        assert!(poison.count() > 0, "foreign gap poisoning path must run");
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let reports = store.assert_rust_spool_shapes_for_test("conditional glob gaps");
        assert!(
            reports
                .iter()
                .flat_map(|request| &request.spool_units)
                .any(|spool| {
                    spool
                        .rows
                        .get("summary_propagated_gaps")
                        .copied()
                        .unwrap_or(0)
                        > 1
                        && spool
                            .summary_writer_visits
                            .get("summary_propagated_gaps")
                            .copied()
                            .unwrap_or(0)
                            > 0
                }),
            "multiple conditional gaps must be written through the accounted spool: {reports:?}"
        );
        let conn = store.conn.lock().unwrap();
        ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        register_point_export_functions(&conn).unwrap();
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        fill_selected_rust_units(&conn).unwrap();
        let selected = |name| {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE context.crate_name=?1 AND context.target_kind='lib'",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        let (provider, app) = (selected("provider"), selected("app"));
        let inventory = pinned("rust_published_open_inventory");
        let gaps = |unit, module, requester| {
            conn.prepare_cached(&inventory.sql)
                .unwrap()
                .query_map(
                    rusqlite::params![unit, module, "macro", "foo", requester, "crate"],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .map(|row| serde_json::from_str::<serde_json::Value>(&row.unwrap()).unwrap())
                .collect::<Vec<_>>()
        };
        assert!(gaps(provider, "crate::facade", app).is_empty());
        let exact = pinned("rust_published_binding_exact");
        let bindings = conn
            .prepare_cached(&exact.sql)
            .unwrap()
            .query_map(
                rusqlite::params![provider, "crate::facade", "macro", "foo", app, "crate"],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, Option<String>>(3)?)),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            bindings
                .iter()
                .all(|(complete, target)| *complete && target.is_none()),
            "{bindings:?}"
        );
        for (module, requester) in [("crate::facade", provider), ("crate", app)] {
            let gaps = gaps(provider, module, requester);
            assert!(
                gaps.iter()
                    .flat_map(|gap| gap["evidence"].as_array().unwrap())
                    .any(|witness| witness["reason"] == "UnknownActivation"
                        && witness["namespace"] == "macro"
                        && witness["origin_module"] == "crate::inner"),
                "{module}: {gaps:?}"
            );
        }
        let forwarded = gaps(app, "crate", app);
        assert!(
            forwarded
                .iter()
                .flat_map(|gap| gap["evidence"].as_array().unwrap())
                .any(|witness| witness["reason"] == "UnknownActivation"
                    && witness["origin_module"] == "crate::inner"
                    && witness["origin_unit_key"]
                        .as_str()
                        .is_some_and(|key| key.len() == 64)
                    && witness.get("member_blob").is_none()),
            "{forwarded:?}"
        );
        assert!(gaps(app, "crate::restricted", app).is_empty());
        assert!(
            conn.query_row(
                "SELECT EXISTS(
                 SELECT 1 FROM rust_summary_inventory_seals
                 JOIN rust_summary_inventory_decisions USING(summary_id)
                 WHERE summary_id=?1 AND mirror_subject='crate::inner::foo'
                   AND module_path='crate' AND source_kind='declaration'
             )",
                [provider],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
        );
        // A routed blocker survives even if the visibility-bearing projection
        // is lost. It must not stand in for an externally visible route.
        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("SAVEPOINT facade_visibility").unwrap();
        assert_eq!(
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::facade::foo'",
                [provider],
            )
            .unwrap(),
            1
        );
        assert!(gaps(provider, "crate::facade", app).is_empty());
        conn.execute_batch("ROLLBACK TO facade_visibility; RELEASE facade_visibility")
            .unwrap();
    }

    /// Open reasons of the published inventory reader: blockers are selected by owner,
    /// namespace and name; an owner-wide blocker is lifted by a complete certificate of the same
    /// owner and name only; a blocker's evidence module is a subject only for an owner-wide one.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 mutation matrix: blocker selection predicates of the published inventory reader had no test"
    )]
    fn published_inventory_selects_blockers_by_owner_namespace_and_name() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY;
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='ex'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "mod gen;\npub mod a;\nmod export_host;\n")
            .file("src/gen.rs", "unknown_items!();\npub fn local() {}\n")
            .file(
                "src/export_host.rs",
                "#[cfg(unknown_build_flag)] #[macro_export] macro_rules! quiet_export { () => {} }",
            )
            .file("src/a.rs", "pub fn local() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let (topology, summary): (i64, i64) = conn
            .query_row(
                "SELECT summary_id,summary_id FROM selected_rust_unit_summaries",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let details = |module: &str, namespace: &str, name: &str| -> usize {
            conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params![topology, module, namespace, name, topology, module],
                    |_| Ok(()),
                )
                .unwrap()
                .count()
        };
        // The macro-generated module `gen` is open: its name is blocked in every namespace of
        // the crate root, and its own names by an owner-wide blocker.
        for namespace in ["type", "value", "macro"] {
            assert_eq!(details("crate", namespace, "gen"), 1, "{namespace}");
            assert_eq!(details("crate", namespace, "elsewhere"), 0, "{namespace}");
        }
        // Both functions have own active declarations. The open inventory of
        // gen cannot shadow its explicit value binding (#12014).
        assert_eq!(details("crate::gen", "value", "local"), 0);
        assert_eq!(details("crate::a", "value", "local"), 0);
        assert_eq!(details("crate", "macro", "quiet_export"), 1);
        assert_eq!(details("crate", "type", "quiet_export"), 0);
        assert_eq!(details("crate", "value", "quiet_export"), 0);
        let origin: String = conn
            .query_row(
                "SELECT json_array(d.mirror_subject,d.source_module_path,m.rel_path,b.inventory_decision_count)
                 FROM rust_resolution_unit_summary_binding_owners o
                 JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
                 JOIN rust_summary_inventory_blocker_links l
                   USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                 JOIN rust_summary_inventory_decisions d USING(summary_id,decision_id)
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 WHERE o.summary_id=?1 AND o.module_path='crate' AND o.kind='module'
                   AND b.namespace='macro' AND b.name='quiet_export' AND b.reason='unknown_activation'",
                [summary],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            origin,
            r#"["crate::export_host::quiet_export","crate::export_host","src/export_host.rs",1]"#
        );

        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        // The stored positive count and blocker survive even if the
        // conditional origin did not survive with them.
        conn.execute_batch("SAVEPOINT routed_cfg_link").unwrap();
        assert_eq!(
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::quiet_export'",
                [summary],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.execute(
                "DELETE FROM rust_summary_inventory_blocker_links
                 WHERE summary_id=?1 AND namespace='macro' AND name='quiet_export'",
                [summary],
            )
            .unwrap(),
            1
        );
        let incomplete: String = conn
            .query_row(
                PUBLISHED_OPEN_INVENTORY,
                rusqlite::params![
                    topology,
                    "crate",
                    "macro",
                    "quiet_export",
                    topology,
                    "crate"
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            incomplete,
            r#"{"evidence":[{"subject_level":"binding","boundary":"workspace_local"}]}"#
        );
        conn.execute_batch("ROLLBACK TO routed_cfg_link; RELEASE routed_cfg_link")
            .unwrap();
        let crate_owner = "SELECT owner_handle FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=?1 AND kind='module' AND module_path='crate'";
        // Namespace selection: only the value-namespace blocker of `gen` remains.
        conn.execute_batch("SAVEPOINT namespaces").unwrap();
        let removed = conn
            .execute(
                &format!("DELETE FROM rust_resolution_unit_summary_binding_blockers WHERE summary_id=?1 AND name='gen' AND namespace<>'value' AND owner_handle=({crate_owner})"),
                [summary],
            )
            .unwrap();
        assert_eq!(removed, 2);
        assert_eq!(details("crate", "value", "gen"), 1);
        assert_eq!(details("crate", "type", "gen"), 0);
        assert_eq!(details("crate", "macro", "gen"), 0);
        conn.execute_batch("ROLLBACK TO namespaces; RELEASE namespaces")
            .unwrap();
        // Evidence module: a named blocker is a subject for its own name only, even when its
        // evidence points at a module that has an open inventory.
        conn.execute_batch("SAVEPOINT evidence").unwrap();
        conn.execute(
            &format!("INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form) SELECT ?1,({crate_owner}),'value','synthetic','OpenBoundary','synthetic',unit_key,'crate::gen','declaration',0,'unplaced' FROM selected_rust_unit_summaries WHERE summary_id=?1"),
            [summary],
        )
        .unwrap();
        assert_eq!(details("crate", "value", "synthetic"), 0);
        assert_eq!(details("crate", "value", "gen"), 1);
        conn.execute_batch("ROLLBACK TO evidence; RELEASE evidence")
            .unwrap();
    }
    #[test]
    #[hardwon(
        "#15058: damage to a direct cfg inventory mirror silently dropped incomplete evidence"
    )]
    fn direct_cfg_inventory_mirror_damage_fails_closed_without_duplicating_valid_origins() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };

        const FAIL_CLOSED_DETAIL: &str =
            r#"{"evidence":[{"subject_level":"binding","boundary":"workspace_local"}]}"#;
        const FAIL_CLOSED_MODULE_DETAIL: &str =
            r#"{"evidence":[{"subject_level":"module","boundary":"workspace_local"}]}"#;

        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='direct_cfg'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                concat!(
                    "#[cfg(flag_a)] pub fn dual() {}\n",
                    "#[cfg(flag_b)] pub fn dual() {}\n",
                    "#[cfg(flag_solo)] pub fn solo() {}\n",
                    "pub mod hidden {\n",
                    "    #[cfg(flag_priv)] fn secret() {}\n",
                    "}\n",
                    "pub mod opened {\n",
                    "    unknown_items!();\n",
                    "    #[path = \"unproven.inc\"]\n",
                    "    pub mod unplaced;\n",
                    "}\n",
                    "pub fn probe() { solo(); }\n",
                ),
            )
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.store().unwrap().as_ref(),
            );
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
                .unwrap();
            brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
                &conn,
            );
            brokk_bifrost_analysis::analyzer::store::rust_crates::register_point_export_functions(
                &conn,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
                [],
            )
            .unwrap();
            brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            let summary: i64 = conn
                .query_row(
                    "SELECT summary_id FROM selected_rust_unit_summaries",
                    [],
                    |row| row.get(0),
                )
                .unwrap();

            let query_rows = |module: &str, namespace: &str, name: &str, requester: &str| {
                conn.prepare_cached(PUBLISHED_OPEN_INVENTORY)
                    .unwrap()
                    .query_map(
                        rusqlite::params![summary, module, namespace, name, summary, requester],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .unwrap()
                    .map(|row| row.unwrap().expect("detail row"))
                    .collect::<Vec<_>>()
            };

            // Verify the published direct cfg blockers exist with positive decision counts.
            let dual_decisions: i64 = conn
                .query_row(
                    "SELECT SUM(b.inventory_decision_count)
                     FROM rust_resolution_unit_summary_binding_owners o
                     JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
                     WHERE o.summary_id=?1 AND o.kind='module' AND o.module_path='crate'
                       AND b.namespace='value' AND b.name='dual' AND b.reason='unknown_activation'",
                    [summary],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                dual_decisions, 2,
                "dual must carry two linked cfg decisions"
            );

            // Undamaged control 1: private conditional item queried from a sibling/parent module
            // produces 0 rows (no false-positive fail-closed row on undamaged stores).
            assert_eq!(
                query_rows("crate::hidden", "value", "secret", "crate"),
                Vec::<String>::new(),
                "undamaged cross-module private cfg item must return 0 rows"
            );

            // Undamaged control 1b: flat placement gaps (`unplaced_module`) legitimately omit
            // `$.evidence` (served by `OPEN_ROUTE`). Placing `unplaced` inside `crate::opened`
            // makes `crate::opened::unplaced` reachable through `crate::opened`'s wildcard
            // blocker so the malformed-evidence arm actually inspects it and must emit only the
            // macro inventory row, never a duplicate fail-closed binding row.
            let unplaced_gaps: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM rust_resolution_unit_summary_gaps
                     WHERE summary_id=?1 AND gap_kind='unplaced_module'
                       AND subject='crate::opened::unplaced'",
                    [summary],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                unplaced_gaps, 1,
                "fixture must publish a flat unplaced_module gap for crate::opened::unplaced"
            );
            let opened_unplaced = query_rows("crate::opened", "type", "unplaced", "crate");
            assert_eq!(
                opened_unplaced.len(),
                1,
                "reachable undamaged flat unplaced_module gap must not emit a duplicate fail-closed row: {opened_unplaced:?}"
            );
            assert!(
                opened_unplaced[0].contains("UnsupportedMacroGeneratedModule")
                    && !opened_unplaced
                        .iter()
                        .any(|row| row == FAIL_CLOSED_DETAIL || row == FAIL_CLOSED_MODULE_DETAIL),
                "reachable undamaged flat unplaced_module gap must keep only the macro row: {opened_unplaced:?}"
            );

            // Undamaged control 2: undamaged dual & solo emit only conditional origins, never
            // the synthetic fail-closed binding row.
            let undamaged_dual = query_rows("crate", "value", "dual", "crate");
            assert_eq!(
                undamaged_dual.len(),
                2,
                "undamaged dual: {undamaged_dual:?}"
            );
            assert!(
                !undamaged_dual.iter().any(|row| row == FAIL_CLOSED_DETAIL),
                "undamaged dual must not emit synthetic fail-closed row: {undamaged_dual:?}"
            );
            assert_eq!(
                undamaged_dual
                    .iter()
                    .filter(|row| row.contains("flag_a"))
                    .count(),
                1
            );
            assert_eq!(
                undamaged_dual
                    .iter()
                    .filter(|row| row.contains("flag_b"))
                    .count(),
                1
            );

            let _fixture =
                brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(&conn);

            // Tamper 1: deleted mirror row (both unknown_activation and conditional_binding gone).
            conn.execute_batch("SAVEPOINT direct_cfg_missing_mirror")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_gaps
                     WHERE summary_id=?1 AND subject='crate::solo'
                       AND gap_kind IN ('unknown_activation','conditional_binding')",
                    [summary],
                )
                .unwrap(),
                2
            );
            assert_eq!(
                query_rows("crate", "value", "solo", "crate"),
                vec![FAIL_CLOSED_DETAIL.to_owned()],
                "deleted direct cfg mirror must emit exactly one fail-closed row"
            );
            conn.execute_batch(
                "ROLLBACK TO direct_cfg_missing_mirror; RELEASE direct_cfg_missing_mirror",
            )
            .unwrap();

            // Tamper 2: deleted mirror element (remove $.evidence[0] from unknown_activation and
            // drop flag_a from conditional_binding; flag_b must survive exactly once alongside
            // exactly one fail-closed row).
            conn.execute_batch("SAVEPOINT direct_cfg_deleted_element")
                .unwrap();
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail=jsonb_remove(detail,'$.evidence[0]')
                 WHERE summary_id=?1 AND gap_kind='unknown_activation' AND subject='crate::dual'",
                [summary],
            )
            .unwrap();
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail=jsonb_set(jsonb_remove(detail,'$.evidence[0]'),'$.evidence_count',1)
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::dual'",
                [summary],
            )
            .unwrap();
            let after_delete = query_rows("crate", "value", "dual", "crate");
            assert_eq!(
                after_delete
                    .iter()
                    .filter(|row| row.as_str() == FAIL_CLOSED_DETAIL)
                    .count(),
                1,
                "deleted mirror element must emit exactly one fail-closed row: {after_delete:?}"
            );
            assert_eq!(
                after_delete
                    .iter()
                    .filter(|row| row.contains("flag_b"))
                    .count(),
                1,
                "surviving valid linked origin must be retained exactly once: {after_delete:?}"
            );
            conn.execute_batch(
                "ROLLBACK TO direct_cfg_deleted_element; RELEASE direct_cfg_deleted_element",
            )
            .unwrap();

            // Tamper 3: mutated mirror element (alter $.evidence[0] in unknown_activation and
            // drop flag_a from conditional_binding; flag_b must survive exactly once alongside
            // exactly one fail-closed row).
            conn.execute_batch("SAVEPOINT direct_cfg_mutated_element")
                .unwrap();
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail=jsonb_set(detail,'$.evidence[0]',jsonb('{\"namespace\":\"type\",\"cfg_condition\":\"tampered\"}'))
                 WHERE summary_id=?1 AND gap_kind='unknown_activation' AND subject='crate::dual'",
                [summary],
            )
            .unwrap();
            conn.execute(
                "UPDATE rust_resolution_unit_summary_gaps
                 SET detail=jsonb_set(jsonb_remove(detail,'$.evidence[0]'),'$.evidence_count',1)
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::dual'",
                [summary],
            )
            .unwrap();
            let after_mutate = query_rows("crate", "value", "dual", "crate");
            assert_eq!(
                after_mutate
                    .iter()
                    .filter(|row| row.as_str() == FAIL_CLOSED_DETAIL)
                    .count(),
                1,
                "mutated mirror element must emit exactly one fail-closed row: {after_mutate:?}"
            );
            assert_eq!(
                after_mutate
                    .iter()
                    .filter(|row| row.contains("flag_b"))
                    .count(),
                1,
                "surviving valid linked origin must be retained exactly once after mutation: {after_mutate:?}"
            );
            conn.execute_batch(
                "ROLLBACK TO direct_cfg_mutated_element; RELEASE direct_cfg_mutated_element",
            )
            .unwrap();

            // Tamper 4: non-array $.evidence payload and string-element $.evidence=["corrupt"]
            // must both fail closed cleanly without SQL error.
            conn.execute_batch("SAVEPOINT direct_cfg_non_array_mirror")
                .unwrap();
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='crate::solo'",
                [summary],
            )
            .unwrap();
            for corrupt in [r#"{"evidence":"corrupt"}"#, r#"{"evidence":["corrupt"]}"#] {
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_gaps
                     SET detail=jsonb(?2)
                     WHERE summary_id=?1 AND gap_kind='unknown_activation' AND subject='crate::solo'",
                    rusqlite::params![summary, corrupt],
                )
                .unwrap();
                assert_eq!(
                    query_rows("crate", "value", "solo", "crate"),
                    vec![FAIL_CLOSED_DETAIL.to_owned()],
                    "corrupt direct cfg mirror payload {corrupt} must fail closed cleanly"
                );
            }
            conn.execute_batch(
                "ROLLBACK TO direct_cfg_non_array_mirror; RELEASE direct_cfg_non_array_mirror",
            )
            .unwrap();

            // Tamper 4b: malformed non-direct wildcard inventory gap must also fail closed
            // instead of silently dropping to 0 rows, and when a surviving valid object shares
            // the evidence array with a corrupt element, the fallback is emitted separately so
            // the surviving object retains its named cause.
            conn.execute_batch("SAVEPOINT wildcard_corrupt_mirror")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_gaps
                     SET detail=jsonb_insert(detail,'$.evidence[#]','corrupt')
                     WHERE summary_id=?1 AND gap_kind='open_export_inventory' AND subject='crate::opened'",
                    [summary],
                )
                .unwrap(),
                1
            );
            let mixed_opened = query_rows("crate::opened", "value", "anything", "crate");
            assert_eq!(
                mixed_opened
                    .iter()
                    .filter(|row| row.as_str() == FAIL_CLOSED_MODULE_DETAIL)
                    .count(),
                1,
                "mixed corrupt wildcard gap must emit a separate fail-closed row: {mixed_opened:?}"
            );
            assert!(
                mixed_opened.iter().any(|row| {
                    row.contains("UnsupportedMacroGeneratedModule") && !row.contains("corrupt")
                }),
                "surviving valid object must retain its named cause separately from fallback: {mixed_opened:?}"
            );
            for corrupt in [
                r#"{"evidence":"corrupt"}"#,
                r#"{"evidence":["corrupt"]}"#,
                r#"{"evidence":[]}"#,
            ] {
                assert_eq!(
                    conn.execute(
                        "UPDATE rust_resolution_unit_summary_gaps
                         SET detail=jsonb(?2)
                         WHERE summary_id=?1 AND gap_kind='open_export_inventory' AND subject='crate::opened'",
                        rusqlite::params![summary, corrupt],
                    )
                    .unwrap(),
                    1
                );
                assert_eq!(
                    query_rows("crate::opened", "value", "anything", "crate"),
                    vec![FAIL_CLOSED_MODULE_DETAIL.to_owned()],
                    "corrupt non-direct inventory gap {corrupt} must fail closed cleanly"
                );
            }
            conn.execute_batch(
                "ROLLBACK TO wildcard_corrupt_mirror; RELEASE wildcard_corrupt_mirror",
            )
            .unwrap();

            // Tamper 5: link-count mismatch (delete one link while leaving intact mirrors; must
            // fail closed once and retain surviving origins exactly once).
            conn.execute_batch("SAVEPOINT direct_cfg_link_count")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "DELETE FROM rust_summary_inventory_blocker_links
                     WHERE summary_id=?1 AND namespace='value' AND name='dual'
                       AND decision_id=(
                         SELECT MIN(decision_id) FROM rust_summary_inventory_blocker_links
                         WHERE summary_id=?1 AND namespace='value' AND name='dual'
                       )",
                    [summary],
                )
                .unwrap(),
                1
            );
            let after_link_delete = query_rows("crate", "value", "dual", "crate");
            assert_eq!(
                after_link_delete
                    .iter()
                    .filter(|row| row.as_str() == FAIL_CLOSED_DETAIL)
                    .count(),
                1,
                "link-count mismatch must emit exactly one fail-closed row: {after_link_delete:?}"
            );
            assert_eq!(
                after_link_delete
                    .iter()
                    .filter(|row| row.contains("flag_a"))
                    .count(),
                1
            );
            assert_eq!(
                after_link_delete
                    .iter()
                    .filter(|row| row.contains("flag_b"))
                    .count(),
                1
            );
            conn.execute_batch("ROLLBACK TO direct_cfg_link_count; RELEASE direct_cfg_link_count")
                .unwrap();

            // End-to-end tamper: persist mirror deletion for `solo` and verify `get_definition`
            // stays Incomplete with UnsupportedSemantic instead of reporting a complete absence.
            assert_eq!(
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_gaps
                     WHERE summary_id=?1 AND subject='crate::solo'
                       AND gap_kind IN ('unknown_activation','conditional_binding')",
                    [summary],
                )
                .unwrap(),
                2
            );
        }

        let lib = project.file("src/lib.rs");
        let source = std::fs::read_to_string(lib.abs_path()).unwrap();
        let probe_offset = source.rfind("solo();").unwrap();
        let outcome = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            vec![DefinitionLookupRequest {
                file: lib.clone(),
                line: None,
                column: None,
                start_byte: Some(probe_offset),
                end_byte: Some(probe_offset + "solo".len()),
            }],
            lib,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .pop()
        .unwrap()
        .0;
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "damaged direct cfg mirror must keep definition lookup incomplete: {outcome:?}"
        );
        let completion = &outcome
            .incomplete_evidence
            .as_ref()
            .expect("incomplete outcome must carry completion evidence")
            .completion;
        assert!(
            matches!(
                completion,
                ResolutionCompletion::Incomplete(reasons)
                    if reasons.iter().any(|reason| matches!(
                        reason,
                        ResolutionIncompleteReason::UnsupportedSemantic(_)
                    ))
            ),
            "damaged direct cfg mirror must report UnsupportedSemantic: {completion:?}"
        );
    }

    #[test]
    #[hardwon("#14160: wildcard inventory had no attributable payload for a newly demanded name")]
    fn rust_binding_inventory_publication_attributes_undemanded_names() {
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['app','provider']\nresolver='2'\n")
            .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
            .file("provider/src/lib.rs", "pub mod opened {\n    opaque_items!();\n    pub fn known() {}\n}\n\
                pub mod same {}\n\
                pub fn same() {}\n\
                #[cfg(unknown_build_flag)] pub fn same() {}\n\
                pub fn dormant() {}\n\
                #[cfg(unknown_build_flag)] pub fn dormant() {}\n\
                #[cfg(unknown_build_flag)] pub mod dormant;\n\
                pub fn alias() {}\n\
                #[cfg(unknown_build_flag)] pub use crate::opened::known as alias;\n\
                #[cfg(unknown_build_flag)] pub use crate::opened::known as maybe;\n\
                #[cfg(unknown_build_flag)] pub fn quiet_function() {}\n\
                extern \"C\" { #[cfg(unknown_build_flag)] pub fn quiet_extern(); }\n\
                #[cfg(unknown_build_flag)] pub struct QuietUnit;\n\
                #[cfg(unknown_build_flag)] pub struct QuietRecord { pub field: u8 }\n\
                #[cfg(unknown_build_flag)] pub mod quiet_dormant;\n")
            .file("provider/src/dormant.rs", "pub fn from_dormant() {}\n")
            .file("provider/src/quiet_dormant.rs", "pub fn from_quiet_dormant() {}\n")
            .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
            .file("app/src/lib.rs", "pub fn probe() {}\n")
            .build();
        let snapshot = |workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer| {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let conn = store.conn.lock().unwrap();
            let summary: i64 = conn
                .query_row(
                    "SELECT s.summary_id
                 FROM resolution_unit_summary_versions v
                 JOIN rust_resolution_unit_summary_contexts s USING(summary_id)
                 JOIN rust_summary_inventory_seals seal USING(summary_id)
                 WHERE v.valid_until IS NULL AND s.crate_name='provider' AND s.target_kind='lib'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let mut statement = conn.prepare(
                "SELECT json_array(b.namespace,b.inventory_decision_count,d.scope_kind,
                        d.module_path,d.source_module_path,m.rel_path,d.source_kind,
                        d.source_namespace,d.macro_name,d.decided,d.replay_covered,
                        json(d.detail)=json(item.value))
                 FROM rust_resolution_unit_summary_binding_owners o
                 CROSS JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
                 CROSS JOIN rust_summary_inventory_blocker_links link
                   USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                 CROSS JOIN rust_summary_inventory_decisions d USING(summary_id,decision_id)
                 CROSS JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 CROSS JOIN rust_resolution_unit_summary_gaps g
                   ON g.summary_id=d.summary_id AND g.gap_kind=d.gap_kind AND g.subject=d.mirror_subject
                 CROSS JOIN json_each(g.detail,'$.evidence') item ON item.key=d.mirror_element_ordinal
                 WHERE o.summary_id=?1 AND o.module_path='crate::opened' AND o.kind='module'
                   AND b.name='' AND b.reason='UnsupportedMacroGeneratedModule'
                 ORDER BY b.namespace",
            ).unwrap();
            let projection = statement
                .query_map([summary], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let coverage: (i64, i64) = conn
                .query_row(
                    "SELECT c.complete,c.explicit_target_occurrences
                 FROM rust_resolution_unit_summary_binding_owners o
                 CROSS JOIN rust_summary_inventory_name_coverage c USING(summary_id,owner_handle)
                 WHERE o.summary_id=?1 AND o.kind='module' AND o.module_path='crate::opened'
                   AND c.namespace='value' AND c.name='known'",
                    [summary],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(coverage, (1, 1));
            let cfg_sources = conn
                .prepare(
                    "SELECT d.mirror_subject,o.module_path,d.source_module_path,m.rel_path,d.source_kind,d.scope_kind
                     FROM rust_summary_inventory_decisions d
                     JOIN rust_resolution_unit_summary_binding_owners o
                       ON o.summary_id=d.summary_id AND o.owner_handle=d.inventory_owner_handle
                     JOIN resolution_unit_summary_members m
                       ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                     WHERE d.summary_id=?1 AND d.gap_kind='unknown_activation'
                       AND d.mirror_subject IN ('crate::alias','crate::same')
                       AND (d.mirror_subject<>'crate::same' OR (
                         SELECT json_group_array(l.namespace ORDER BY l.namespace)
                         FROM rust_summary_inventory_blocker_links l
                         WHERE l.summary_id=d.summary_id AND l.decision_id=d.decision_id
                       )=json_array('value'))
                     ORDER BY d.mirror_subject",
                )
                .unwrap()
                .query_map([summary], |row| {
                    Ok([
                        row.get::<_, String>(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?,
                    ])
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                cfg_sources,
                [
                    [
                        "crate::alias",
                        "crate",
                        "crate",
                        "provider/src/lib.rs",
                        "import",
                        "namespace_inventory"
                    ],
                    [
                        "crate::same",
                        "crate",
                        "crate",
                        "provider/src/lib.rs",
                        "declaration",
                        "namespace_inventory"
                    ],
                ],
                "named cfg sources use their placed owner even when the mirror subject names a child module",
            );
            let shared_activation: String = conn
                .query_row(
                    "SELECT json_group_array(json_array(d.source_kind,
                              json(d.detail)=json(item.value)) ORDER BY d.mirror_element_ordinal)
                     FROM rust_summary_inventory_decisions d
                     JOIN rust_resolution_unit_summary_gaps g
                       ON g.summary_id=d.summary_id AND g.gap_kind=d.gap_kind AND g.subject=d.mirror_subject
                     JOIN json_each(g.detail,'$.evidence') item ON item.key=d.mirror_element_ordinal
                     WHERE d.summary_id=?1 AND g.gap_kind='unknown_activation' AND g.subject='crate::dormant'",
                    [summary],
                    |row| row.get(0),
                )
                .unwrap();
            let mut shared_activation: Vec<(String, i64)> =
                serde_json::from_str(&shared_activation).unwrap();
            shared_activation.sort();
            assert_eq!(
                shared_activation,
                [
                    ("declaration".into(), 1),
                    ("declaration".into(), 1),
                    ("module".into(), 1),
                ]
            );
            let quiet_cfg = conn
                .prepare(
                    "SELECT json_array(b.name,b.namespace,b.blocker_ordinal,b.inventory_decision_count,
                                       d.scope_kind,d.source_kind,m.rel_path,d.mirror_subject)
                     FROM rust_resolution_unit_summary_binding_owners o
                     JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
                     LEFT JOIN rust_summary_inventory_blocker_links l
                       USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                     LEFT JOIN rust_summary_inventory_decisions d USING(summary_id,decision_id)
                     LEFT JOIN resolution_unit_summary_members m
                       ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                     WHERE o.summary_id=?1 AND o.module_path='crate' AND o.kind='module'
                       AND b.name IN ('maybe','quiet_function','QuietUnit','QuietRecord','quiet_dormant','quiet_extern')
                       AND b.reason='unknown_activation'
                       AND NOT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_names n
                         WHERE n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle AND n.name=b.name)
                     ORDER BY b.name,b.namespace,b.blocker_ordinal",
                )
                .unwrap()
                .query_map([summary], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                quiet_cfg,
                [
                    ("QuietRecord", "type", 0, "declaration"),
                    ("QuietUnit", "type", 0, "declaration"),
                    ("QuietUnit", "value", 0, "declaration"),
                    ("maybe", "macro", 0, "import"),
                    ("maybe", "type", 0, "import"),
                    ("maybe", "value", 0, "import"),
                    ("quiet_dormant", "type", 0, "declaration"),
                    ("quiet_dormant", "type", 1, "module"),
                    ("quiet_extern", "value", 0, "declaration"),
                    ("quiet_function", "value", 0, "declaration"),
                ]
                .map(|(name, namespace, ordinal, kind)| serde_json::json!([
                    name,
                    namespace,
                    ordinal,
                    1,
                    "namespace_inventory",
                    kind,
                    (kind != "module").then_some("provider/src/lib.rs"),
                    format!("crate::{name}")
                ])
                .to_string())
            );
            (summary, projection)
        };
        use brokk_bifrost_analysis::analyzer::{WorkspaceAnalyzer, tree_sitter_analyzer};
        let build = |context| {
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                project.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            super::super::ensure_test_analyzer_resolution(workspace.analyzer());
            workspace
        };
        let context =
            tree_sitter_analyzer::ephemeral_store_context(project.project_dyn().as_ref()).unwrap();
        let workspace = build(context);
        let (original, rows) = snapshot(&workspace);
        let expected = ["macro", "type", "value"].map(|namespace| {
            serde_json::json!([
                namespace,
                1,
                "module_inventory",
                "crate::opened",
                "crate::opened",
                "provider/src/lib.rs",
                "invocation",
                "macro",
                "opaque_items",
                0,
                0,
                1
            ])
            .to_string()
        });
        assert_eq!(rows, expected);

        let app = project.file("app/src/lib.rs");
        app.write("pub fn probe() { provider::opened::new_missing(); }\n")
            .unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([app]));
        super::super::ensure_test_analyzer_resolution(updated.analyzer());
        assert_eq!(snapshot(&updated), (original, rows.clone()));
        let context =
            tree_sitter_analyzer::ephemeral_store_context(project.project_dyn().as_ref()).unwrap();
        let fresh = build(context);
        let (fresh_summary, fresh_rows) = snapshot(&fresh);
        assert_eq!(fresh_rows, rows);

        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            fresh.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("SAVEPOINT inventory_retirement")
            .unwrap();
        conn.execute(
            "DELETE FROM resolution_unit_summary_versions WHERE summary_id=?1",
            [fresh_summary],
        )
        .unwrap();
        // Route inputs deliberately retain their summary until the route cache is removed.
        conn.execute(
            "DELETE FROM rust_package_route_unit_inputs WHERE summary_id=?1",
            [fresh_summary],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM resolution_unit_summaries WHERE summary_id=?1",
            [fresh_summary],
        )
        .unwrap();
        for table in [
            "rust_summary_inventory_seals",
            "rust_summary_inventory_decisions",
            "rust_summary_inventory_blocker_links",
            "rust_summary_inventory_name_coverage",
        ] {
            let count: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE summary_id=?1"),
                    [fresh_summary],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "{table}");
        }
        conn.execute_batch("ROLLBACK TO inventory_retirement; RELEASE inventory_retirement")
            .unwrap();
    }

    #[test]
    #[hardwon(
        "#14160: inventory gaps lost exact module, invocation, import, and declaration placements"
    )]
    fn rust_binding_inventory_preserves_emitting_modules() {
        const CONDITIONAL_SOURCE: &str = "
            #[cfg(unknown_build_flag)] pub use crate::other::*;
            #[cfg(unknown_build_flag)] pub fn conditional_item() {}
        ";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='inventory'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                ".cargo/config.toml",
                "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n",
            )
            .file(
                "src/lib.rs",
                r#"
                pub mod opened { opaque_items!(); }
                pub mod pending {}
                pub use crate::opened::unavailable as pending;
                fn local_scope() { use crate::opened::unavailable as lexical_pending; }
                pub fn dormant() {}
                #[cfg(unknown_build_flag)] pub mod dormant;
                pub mod included {
                    include!("first_items.rs");
                    include!("second_items.rs");
                }
                pub use crate::included::unavailable as repeat_pending;
                pub mod conditional {
                    include!("first_import.rs");
                    include!("second_import.rs");
                }
                mod other { pub fn exposed() {} }
                macro_rules! decorate { ($($item:item)*) => { $(#[cfg(unix)] $item)* }; }
                pub mod macro_source {
                    decorate! {
                        pub mod replayed { pub fn item() {} }
                        #[cfg(unknown_build_flag)] pub fn uncertain() {}
                    }
                }
                pub use crate::macro_source::replayed::Unavailable as forwarded_replay;
                mod external;
                mod macro_pair {
                    include!("first_body.rs");
                    include!("second_body.rs");
                }
                mod inline {
                    fn body() {
                        #[macro_export] macro_rules! exported_inline { () => {} }
                    }
                }
            "#,
            )
            .file("src/dormant.rs", "pub fn from_dormant() {}")
            .file("src/first_items.rs", "opaque_repeated!();")
            .file("src/second_items.rs", "opaque_repeated!();")
            .file("src/first_import.rs", CONDITIONAL_SOURCE)
            .file("src/second_import.rs", CONDITIONAL_SOURCE)
            .file(
                "src/first_body.rs",
                "fn hold() { #[macro_export] macro_rules! exported_pair { () => {} } }",
            )
            .file(
                "src/second_body.rs",
                "fn hold() { #[macro_export] macro_rules! exported_pair { () => {} } }",
            )
            .file(
                "src/external.rs",
                "fn body() { #[macro_export] macro_rules! exported_external { () => {} } }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        let summary: i64 = conn
            .query_row(
                "SELECT s.summary_id FROM rust_resolution_unit_summary_contexts s
                 JOIN resolution_unit_summary_versions v USING(summary_id)
                 WHERE v.valid_until IS NULL AND s.crate_name='inventory' AND s.target_kind='lib'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // Unplaced root blockers can share a declaration ordinal across
        // different emitting modules. Check the count at the blocker key.
        let macros = conn
            .prepare(
                "SELECT d.source_module_path,d.source_container_path,d.source_kind,m.rel_path
                 FROM rust_summary_inventory_decisions d
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 WHERE d.summary_id=?1 AND d.module_path='crate' AND d.mirror_subject='crate'
                   AND d.gap_namespace='macro' AND d.reason='UnloweredDeclaration'
                   AND EXISTS(SELECT 1 FROM rust_summary_inventory_blocker_links l
                     JOIN rust_resolution_unit_summary_binding_blockers b
                       USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                     WHERE l.summary_id=d.summary_id AND l.decision_id=d.decision_id
                       AND b.namespace='macro' AND b.name=''
                       AND b.inventory_decision_count=(
                         SELECT count(*) FROM rust_summary_inventory_blocker_links origin
                         WHERE origin.summary_id=b.summary_id
                           AND origin.owner_handle=b.owner_handle AND origin.namespace=b.namespace
                           AND origin.name=b.name AND origin.blocker_ordinal=b.blocker_ordinal))
                 ORDER BY d.source_module_path,m.rel_path",
            )
            .unwrap()
            .query_map([summary], |row| {
                Ok([
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                ])
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            macros,
            [
                [
                    "crate::external",
                    "crate::external",
                    "declaration",
                    "src/external.rs"
                ],
                [
                    "crate::inline",
                    "crate::inline",
                    "declaration",
                    "src/lib.rs"
                ],
                [
                    "crate::macro_pair",
                    "crate::macro_pair",
                    "declaration",
                    "src/first_body.rs"
                ],
                [
                    "crate::macro_pair",
                    "crate::macro_pair",
                    "declaration",
                    "src/second_body.rs"
                ],
            ]
        );
        let enclosed: String = conn
            .query_row(
                "SELECT json_array(d.module_path,d.source_module_path,d.source_container_path,m.rel_path)
                 FROM rust_summary_inventory_decisions d
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 WHERE d.summary_id=?1 AND d.module_path='crate::macro_source::replayed'
                   AND d.source_kind='invocation' AND d.macro_name='decorate' AND d.decided=1",
                [summary],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            enclosed,
            r#"["crate::macro_source::replayed","crate::macro_source","crate::macro_source","src/lib.rs"]"#
        );
        let pending_source: String = conn
            .query_row(
                "SELECT json_array(d.module_path,d.source_module_path,d.source_container_path,
                                  d.source_invocation_occurrence_id=original.source_invocation_occurrence_id)
                 FROM rust_summary_inventory_decisions d
                 JOIN rust_summary_inventory_decisions original
                   ON d.summary_id=original.summary_id AND original.module_path='crate::macro_source::replayed'
                   AND original.source_kind='invocation' AND original.macro_name='decorate'
                 WHERE d.summary_id=?1 AND d.mirror_subject='crate::forwarded_replay'
                  AND d.reason='OpenBoundary' AND d.source_kind='invocation' AND d.gap_namespace='value'",
                [summary],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            pending_source,
            r#"["crate","crate::macro_source","crate::macro_source",1]"#
        );
        let lexical: (bool, bool, bool) = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_gaps g,
                            json_each(g.detail,'$.evidence') e
                         WHERE g.summary_id=?1 AND g.subject='crate::lexical_pending'
                           AND json_extract(e.value,'$.binder_scope')>0),
                        EXISTS(SELECT 1 FROM rust_summary_inventory_decisions d
                         WHERE d.summary_id=?1 AND d.mirror_subject='crate::lexical_pending'
                           AND json_type(d.detail,'$.binder_scope')='integer'
                           AND (json_extract(d.detail,'$.binder_scope')<>0
                             OR json_extract(d.detail,'$.member_blob')<>0)),
                        EXISTS(SELECT 1 FROM rust_summary_inventory_decisions d
                         WHERE d.summary_id=?1 AND d.mirror_subject='crate::lexical_pending'
                           AND json_extract(d.detail,'$.binder_scope')=0
                           AND json_extract(d.detail,'$.member_blob')=0)",
                [summary],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(lexical, (true, false, true));

        let links = conn
            .prepare(
                "SELECT d.mirror_subject,d.module_path,d.gap_namespace,d.source_module_path,d.source_kind,
                        o.module_path,l.name,l.namespace
                 FROM rust_summary_inventory_decisions d
                 CROSS JOIN rust_summary_inventory_blocker_links l USING(summary_id,decision_id)
                 JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id,owner_handle)
                 WHERE d.summary_id=?1 AND (
                     (d.mirror_subject='crate::dormant' AND d.gap_kind='unknown_activation' AND d.source_kind='module')
                     OR (d.mirror_subject='crate::opened' AND d.source_kind='invocation' AND o.module_path='crate'
                         AND (l.name='opened' OR (l.name='pending' AND l.namespace='value')))
                 )
                 ORDER BY d.mirror_subject,o.module_path,l.name,l.namespace",
            )
            .unwrap()
            .query_map([summary], |row| {
                Ok([
                    row.get::<_, String>(0)?, row.get(1)?, row.get(2)?, row.get(3)?,
                    row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?,
                ])
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            links,
            [
                [
                    "crate::dormant",
                    "crate",
                    "type",
                    "crate",
                    "module",
                    "crate",
                    "dormant",
                    "type"
                ],
                [
                    "crate::opened",
                    "crate::opened",
                    "macro",
                    "crate::opened",
                    "invocation",
                    "crate",
                    "opened",
                    "type"
                ],
                [
                    "crate::opened",
                    "crate::opened",
                    "macro",
                    "crate::opened",
                    "invocation",
                    "crate",
                    "pending",
                    "value"
                ],
            ]
        );
        let includes = conn
            .prepare(
                "SELECT json_array(l.name,m.rel_path,b.inventory_decision_count,
                                CASE WHEN l.name='' THEN b.evidence_member_ordinal=d.source_member_ordinal END)
                 FROM rust_summary_inventory_decisions d
                 JOIN rust_summary_inventory_blocker_links l USING(summary_id,decision_id)
                 JOIN rust_resolution_unit_summary_binding_blockers b
                   USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 WHERE d.summary_id=?1 AND d.scope_kind='module_inventory' AND d.source_kind='invocation'
                   AND d.module_path='crate::included' AND d.macro_name='opaque_repeated'
                   AND l.name IN ('','repeat_pending') AND l.namespace='value'
                 ORDER BY l.name,m.rel_path",
            )
            .unwrap()
            .query_map([summary], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            includes,
            [
                r#"["","src/first_items.rs",1,1]"#,
                r#"["","src/second_items.rs",1,1]"#,
                r#"["repeat_pending","src/first_items.rs",2,null]"#,
                r#"["repeat_pending","src/second_items.rs",2,null]"#
            ]
        );
        let imports = conn
            .prepare(
                "SELECT json_array(m.rel_path,b.inventory_decision_count,
                                b.evidence_member_ordinal=d.source_member_ordinal,
                                b.evidence_import_ordinal=d.source_import_ordinal)
                 FROM rust_summary_inventory_decisions d
                 JOIN rust_summary_inventory_blocker_links l USING(summary_id,decision_id)
                 JOIN rust_resolution_unit_summary_binding_blockers b
                   USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 WHERE d.summary_id=?1 AND d.scope_kind='module_inventory' AND d.source_kind='import'
                   AND d.module_path='crate::conditional' AND d.gap_kind='unknown_activation'
                   AND l.name='' AND l.namespace='value'
                 ORDER BY m.rel_path",
            )
            .unwrap()
            .query_map([summary], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            imports,
            [
                r#"["src/first_import.rs",1,1,1]"#,
                r#"["src/second_import.rs",1,1,1]"#
            ]
        );
        let declarations = conn
            .prepare(
                "SELECT json_array(d.gap_kind,m.rel_path,d.scope_kind,
                                   json(d.detail)=json(evidence.value))
                 FROM rust_summary_inventory_decisions d
                 JOIN resolution_unit_summary_members m
                   ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                 JOIN rust_resolution_unit_summary_gaps g
                   ON g.summary_id=d.summary_id AND g.gap_kind=d.gap_kind AND g.subject=d.mirror_subject
                 JOIN json_each(g.detail,'$.evidence') evidence ON evidence.key=d.mirror_element_ordinal
                 WHERE d.summary_id=?1 AND d.module_path='crate::conditional' AND d.source_kind='declaration'
                 ORDER BY d.gap_kind,m.rel_path",
            )
            .unwrap()
            .query_map([summary], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            declarations,
            [
                r#"["unknown_activation","src/first_import.rs","namespace_inventory",1]"#,
                r#"["unknown_activation","src/second_import.rs","namespace_inventory",1]"#,
            ]
        );
    }

    #[test]
    #[hardwon("#14160: ambiguous glob inventory discarded distinct include placements")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_binding_inventory_preserves_ambiguous_glob_placements_across_reopen() {
        use brokk_bifrost_analysis::analyzer::{
            WorkspaceAnalyzer, tree_sitter_analyzer::persistent_store_context_without_automatic_gc,
        };
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='inventory_globs'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                r#"
                pub mod left { pub mod event { pub struct Left; } }
                pub mod right { pub mod event { pub struct Right; } }
                pub mod mid { pub use crate::left::*; pub use crate::right::*; }
                pub mod affected {
                    include!("first_glob.rs");
                    include!("second_glob.rs");
                }
                mod probe;
                "#,
            )
            .file("src/first_glob.rs", "pub use crate::mid::event::*;")
            .file("src/second_glob.rs", "pub use crate::mid::event::*;")
            .file("src/probe.rs", "pub fn probe() -> usize { 1 }")
            .build();
        let build_persistent = || {
            let project = project.project_dyn();
            let context = persistent_store_context_without_automatic_gc(project.as_ref()).unwrap();
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                project,
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            super::super::ensure_test_analyzer_resolution(workspace.analyzer());
            workspace
        };
        let snapshot = |workspace: &WorkspaceAnalyzer| {
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            );
            let conn = store.read_conn().unwrap();
            let summary: i64 = conn.query_row(
                "SELECT s.summary_id FROM rust_resolution_unit_summary_contexts s
                 JOIN rust_resolution_unit_summary_versions v USING(summary_id)
                 JOIN resolution_unit_summary_versions selected
                   USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                 WHERE selected.valid_until IS NULL AND s.crate_name='inventory_globs' AND s.target_kind='lib'",
                [], |row| row.get(0),
            ).unwrap();
            let evidence: i64 = conn.query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_gaps g, json_each(g.detail,'$.evidence') item
                 WHERE g.summary_id=?1 AND g.gap_kind='open_export_inventory' AND g.subject='crate::affected'
                   AND json_extract(item.value,'$.reason')='AmbiguousGlobSource'",
                [summary], |row| row.get(0),
            ).unwrap();
            assert!(
                evidence > 0,
                "selected summary retains ambiguous glob evidence"
            );
            let mut statement = conn
                .prepare(
                    "SELECT json_array(m.rel_path,b.inventory_decision_count,
                                b.evidence_member_ordinal=d.source_member_ordinal,
                                b.evidence_import_ordinal=d.source_import_ordinal,
                                json(d.detail)=json(item.value))
                     FROM rust_summary_inventory_decisions d
                     JOIN rust_summary_inventory_blocker_links l USING(summary_id,decision_id)
                     JOIN rust_resolution_unit_summary_binding_blockers b
                       USING(summary_id,owner_handle,namespace,name,blocker_ordinal)
                     JOIN resolution_unit_summary_members m
                       ON m.summary_id=d.summary_id AND m.member_ordinal=d.source_member_ordinal
                     JOIN rust_resolution_unit_summary_gaps g
                       ON g.summary_id=d.summary_id AND g.gap_kind=d.gap_kind AND g.subject=d.mirror_subject
                     JOIN json_each(g.detail,'$.evidence') item ON item.key=d.mirror_element_ordinal
                     WHERE d.summary_id=?1 AND d.scope_kind='module_inventory' AND d.source_kind='import'
                       AND d.module_path='crate::affected' AND d.reason='AmbiguousGlobSource'
                       AND l.name='' AND l.namespace='value'
                     ORDER BY m.rel_path",
                )
                .unwrap();
            statement
                .query_map([summary], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let workspace = build_persistent();
        let before = snapshot(&workspace);
        assert_eq!(
            before,
            [
                r#"["src/first_glob.rs",1,1,1,1]"#,
                r#"["src/second_glob.rs",1,1,1,1]"#
            ]
        );
        let probe = project.file("src/probe.rs");
        probe.write("pub fn probe() -> usize { 2 }").unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([probe]));
        super::super::ensure_test_analyzer_resolution(updated.analyzer());
        assert_eq!(snapshot(&updated), before);
        drop(updated);
        drop(workspace);
        assert_eq!(snapshot(&build_persistent()), before);
        let fresh = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(fresh.analyzer());
        assert_eq!(snapshot(&fresh), before);
    }

    /// The macro-use prelude is inherited from the provider crate's root owner only, with the
    /// provider's own open reasons.
    #[test]
    #[hardwon(
        "#11173: M3 family 2 mutation matrix: prelude owner selection of the published readers had no test"
    )]
    fn the_inherited_macro_prelude_reads_the_providers_root_owner_and_gaps() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::{
            PUBLISHED_EXPORT, PUBLISHED_OPEN_INVENTORY,
        };
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nresolver=\"2\"\nmembers=[\"dep_one\",\"dep_two\",\"prov\",\"user\"]\n")
            .file("dep_one/Cargo.toml", "[package]\nname='dep_one'\nversion='0.0.0'\nedition='2021'\n")
            .file("dep_one/src/lib.rs", "#[macro_export]\nmacro_rules! shared { () => {} }\n")
            .file("dep_two/Cargo.toml", "[package]\nname='dep_two'\nversion='0.0.0'\nedition='2021'\n")
            .file("dep_two/src/lib.rs", "#[macro_export]\nmacro_rules! shared { () => {} }\n")
            .file("prov/Cargo.toml", "[package]\nname='prov'\nversion='0.0.0'\nedition='2021'\n[dependencies]\ndep_one={path=\"../dep_one\"}\ndep_two={path=\"../dep_two\"}\n")
            .file("prov/src/lib.rs", "pub use dep_one::shared;\npub mod extra {\n    pub use dep_two::shared;\n}\nmod gen;\n")
            .file("prov/src/gen.rs", "unknown_items!();\n")
            .file("user/Cargo.toml", "[package]\nname='user'\nversion='0.0.0'\nedition='2021'\n[dependencies]\nprov={path=\"../prov\"}\n")
            .file("user/src/lib.rs", "#[macro_use]\nextern crate prov;\npub mod nested;\n")
            .file("user/src/nested.rs", "pub fn run() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust','rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries selected JOIN resolution_unit_summary_members member USING(summary_id))", []).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let user: i64 = conn
            .query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name='user'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let count = |sql: &str, name: &str| -> usize {
            conn.prepare_cached(sql)
                .unwrap()
                .query_map(
                    rusqlite::params![user, "crate::nested", "macro", name, user, "crate::nested"],
                    |_| Ok(()),
                )
                .unwrap()
                .count()
        };
        // Only the provider's root `pub use dep_one::shared` is inherited; its `extra` module's
        // `dep_two::shared` is not part of the prelude.
        assert_eq!(count(PUBLISHED_EXPORT, "shared"), 1);
        // The provider's open inventory (not the user's closed one) is reported, for the name
        // its macro-generated module blocks and for no other.
        assert_eq!(count(PUBLISHED_OPEN_INVENTORY, "gen"), 1);
        assert_eq!(count(PUBLISHED_OPEN_INVENTORY, "missing"), 0);
    }

    /// External globs can bind any namespace, while a root macro-use import
    /// contributes to every macro lookup from its crate. Helper proof sees both.
    /// Ordinary point lookup inventory reports only the requested module's own
    /// unindexed external glob, and always as an external boundary: an external
    /// macro-use crate alone never opens it.
    #[test]
    #[hardwon("#4458: unindexed external imports left derive-helper proof falsely closed")]
    fn unindexed_external_scope_keeps_point_inventory_an_external_boundary() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nunindexed='1'\n",
            )
            .file(
                "src/lib.rs",
                "#[macro_use] extern crate unindexed; pub mod inner { use unindexed::prelude::*; }",
            )
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer
                .store()
                .expect("the fixture builds a store")
                .as_ref(),
        );
        let conn = store.conn.lock().expect("the fixture store lock");
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute(
            "INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let (topology, blob): (i64, i64) = conn
            .query_row(
                "SELECT summary_id,blob_id FROM selected_rust_placement_sources WHERE container_path='crate' AND rel_path='src/lib.rs'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')",
            [blob],
        )
        .unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();

        for (module, namespace, name, expected) in [
            (
                "crate::inner",
                "macro",
                "missing_macro",
                "UnindexedExternalGlobImport",
            ),
            (
                "crate",
                "macro",
                "missing_macro",
                "UnindexedExternalMacroUseImport",
            ),
        ] {
            let helper_scope_open = conn
                .prepare(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::UNINDEXED_SCOPE)
                .unwrap()
                .exists(rusqlite::params![
                    topology, module, namespace, name, topology, module
                ])
                .unwrap();
            assert!(helper_scope_open, "{module} {namespace} {name}: {expected}");
            let point_inventory = conn
                .prepare(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params![topology, module, namespace, name, topology, module],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let point_inventory = point_inventory
                .iter()
                .map(|row| serde_json::from_str::<serde_json::Value>(row).unwrap())
                .collect::<Vec<_>>();
            if expected == "UnindexedExternalGlobImport" {
                assert_eq!(
                    point_inventory,
                    [serde_json::json!({"evidence": [{
                        "subject_level": "binding",
                        "reason": "OpenBoundary",
                        "boundary": "external_declared_unindexed",
                        "inventory": {"reason": "UncertifiedExternalGlob"},
                    }]})],
                    "an external glob stays an external boundary for ordinary name lookups"
                );
            } else {
                assert!(
                    point_inventory.is_empty(),
                    "an external macro-use crate does not open ordinary name lookups: {point_inventory:?}"
                );
            }
        }
    }

    fn assert_rust_workspace_graph_builds(project: &BuiltInlineTestProject, failure: &str) {
        use brokk_bifrost_rust_analysis::analyzer::rust::native_graph::build_rust_native_workspace_graph_for_files;

        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let files = analyzer
            .source_file_inventory()
            .rows
            .into_iter()
            .filter(|file| {
                brokk_bifrost_core::analyzer::common::language_for_file(file) == Language::Rust
            })
            .collect::<Vec<_>>();
        if let Err(error) = build_rust_native_workspace_graph_for_files(
            &analyzer,
            &files,
            8,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        ) {
            panic!("{failure}: {error}");
        }
    }

    #[test]
    fn imported_macro_definition_matches_the_source_declaration() {
        let source = "use provider::chosen as renamed;\nuse provider::*;\nfn named() { renamed!(); }\nfn glob() { chosen!(); }\n";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='provider'}\n",
            )
            .file("src/lib.rs", source)
            .file(
                "provider/Cargo.toml",
                "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "provider/src/lib.rs",
                "#[macro_export]\nmacro_rules! chosen { () => {} }\n",
            )
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
        )
        .unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();

        let declaration: u32 = conn
            .query_row(
                "SELECT definitions.declaration_id FROM source_rust_macro_definitions definitions
             JOIN resolution_unit_summary_members member ON member.blob_id=definitions.blob_id
             WHERE member.rel_path='provider/src/lib.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();

        for (name, is_glob) in [("renamed", false), ("chosen", true)] {
            let position = source.find(&format!("{name}!")).expect("macro invocation") as i64;
            let params = rusqlite::params!["src/lib.rs", position, name];
            let summary = conn
                .prepare(SELECT_IMPORTED_MACRO_DEFINITION)
                .unwrap()
                .query_map(params, |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(summary.len(), 1, "macro={name:?}: {summary:?}");
            assert_eq!(summary[0].0, "provider/src/lib.rs");
            assert_eq!(summary[0].1, declaration);
            assert_eq!(summary[0].3, is_glob, "macro={name:?}: {summary:?}");
        }
    }

    /// The three answers a file no Cargo target mounts must give, and the one
    /// workspace shape that is not that case.
    ///
    /// `extra/orphan.rs` is in the workspace and in no Cargo target of it, so
    /// the derivation gives it its own `detached` topology whose `crate` root
    /// holds only that file. `crate::helpers::helper()` out of it used to walk
    /// that synthetic root, find nothing, and answer a decided negative, while
    /// the whole-workspace projection called itself complete and the dead-code
    /// report published "dead, 0 usages" for every declaration in the file.
    #[test]
    #[hardwon("fef6e65216dc: a detached file under no Cargo target is incomplete, not absent")]
    fn a_file_under_no_cargo_target_answers_incomplete_and_stops_the_projection() {
        use brokk_bifrost_rust_analysis::analyzer::rust::native_graph::RustNativeWorkspaceGraphOutcome;

        use brokk_bifrost_rust_analysis::analyzer::rust::native_graph::build_rust_native_workspace_graph_for_files;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        const ORPHAN: &str = "fn caller_one() { crate::helpers::helper(); }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod helpers;")
            .file("src/helpers.rs", "pub fn helper() {}")
            .file("extra/orphan.rs", ORPHAN)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        super::super::ensure_test_analyzer_resolution(&analyzer);

        let file = project.file("extra/orphan.rs");
        let start = ORPHAN.find("helper()").expect("call site");
        let outcome = resolve_definition_batch_with_trace(
            &analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "helper".len()),
            }],
            file,
            std::sync::Arc::<str>::from(ORPHAN),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let answer = &outcome[0].0;
        assert_eq!(
            answer.status,
            DefinitionLookupStatus::Incomplete,
            "a crate-rooted route out of an unmounted file is not a proved absence: {answer:?}"
        );
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("unmounted_file(")),
            "the incompleteness must name the file it is about: {answer:?}"
        );

        let files = analyzer
            .source_file_inventory()
            .rows
            .into_iter()
            .filter(|file| {
                brokk_bifrost_core::analyzer::common::language_for_file(file) == Language::Rust
            })
            .collect::<Vec<_>>();
        let projection = build_rust_native_workspace_graph_for_files(
            &analyzer,
            &files,
            8,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .expect("projection");
        assert!(
            matches!(projection, RustNativeWorkspaceGraphOutcome::Incomplete(_)),
            "a whole-workspace projection that admits an unmounted file cannot be complete"
        );

        // The same workspace with the file taken out: the incompleteness above
        // is the orphan's and not this fixture's.
        let mounted = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod helpers;")
            .file("src/helpers.rs", "pub fn helper() {}")
            .build();
        let mounted_analyzer = RustAnalyzer::from_project(mounted.project().clone());
        super::super::ensure_test_analyzer_resolution(&mounted_analyzer);
        let mounted_files = mounted_analyzer
            .source_file_inventory()
            .rows
            .into_iter()
            .filter(|file| {
                brokk_bifrost_core::analyzer::common::language_for_file(file) == Language::Rust
            })
            .collect::<Vec<_>>();
        assert!(
            matches!(
                build_rust_native_workspace_graph_for_files(
                    &mounted_analyzer,
                    &mounted_files,
                    8,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
                .expect("projection"),
                RustNativeWorkspaceGraphOutcome::Complete(_)
            ),
            "the crate this workspace does declare still projects completely"
        );
    }

    /// An impl method whose trait header is not proved keeps the fallback
    /// implicit-caller endpoint, but the projection cannot call itself the
    /// whole answer.
    #[test]
    fn a_graph_with_an_unproved_impl_header_is_incomplete() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;
        use brokk_bifrost_rust_analysis::analyzer::rust::native_graph::{
            RustNativeWorkspaceGraphOutcome, build_rust_native_workspace_graph_for_files,
        };
        let project = |attribute: &str| {
            let project = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[features]\none=[]\n",
                )
                .file(
                    "src/lib.rs",
                    format!(
                        "pub trait Run {{ fn run(&self); }}\n\
                         pub struct S;\n\
                         {attribute}impl Run for S {{ fn run(&self) {{}} }}\n\
                         pub fn go(s: &S) {{ s.run(); }}\n"
                    ),
                )
                .build();
            let analyzer = RustAnalyzer::from_project(project.project().clone());
            let token = brokk_bifrost_core::cancellation::CancellationToken::new();
            let outcome = analyzer.ensure_resolution_for_tool(&token, &token).unwrap();
            assert!(
                matches!(
                    outcome,
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ),
                "{outcome:?}"
            );
            let files = analyzer
                .source_file_inventory()
                .rows
                .into_iter()
                .filter(|file| {
                    brokk_bifrost_core::analyzer::common::language_for_file(file)
                        == brokk_bifrost_core::analyzer::model::Language::Rust
                })
                .collect::<Vec<_>>();
            let outcome = build_rust_native_workspace_graph_for_files(
                &analyzer,
                &files,
                8,
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
            .expect("projection");
            drop(project);
            outcome
        };
        assert!(
            matches!(project(""), RustNativeWorkspaceGraphOutcome::Complete(_)),
            "control: a plain trait impl projects completely"
        );
        assert!(
            matches!(
                project("#[cfg(feature = \"one\")] "),
                RustNativeWorkspaceGraphOutcome::Incomplete(_)
            ),
            "a cfg-conditional impl header is open, so the projection is incomplete"
        );
    }

    /// A leading `::name` out of a file no Cargo target mounts has no edition:
    /// edition 2015 reads `::foo` as the crate root's `foo`, and 2018 and later
    /// as an extern-prelude crate that is not there. The root is undecided, and
    /// the route used to die in the file's own synthetic crate with no
    /// incompleteness, which the caller read as a complete missing target.
    #[test]
    #[hardwon("#11265: an unavailable absolute root reported a complete missing target")]
    fn an_absolute_path_out_of_an_unmounted_file_answers_incomplete() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        const ORPHAN: &str = "mod foo { pub fn item() {} }\nfn caller() { ::foo::item(); }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "")
            .file("extra/orphan.rs", ORPHAN)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        super::super::ensure_test_analyzer_resolution(&analyzer);

        let file = project.file("extra/orphan.rs");
        let start = ORPHAN.find("item();").expect("call site");
        let outcome = resolve_definition_batch_with_trace(
            &analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "item".len()),
            }],
            file,
            std::sync::Arc::<str>::from(ORPHAN),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let answer = &outcome[0].0;
        assert_eq!(
            answer.status,
            DefinitionLookupStatus::Incomplete,
            "an absolute root with no edition is not a proved absence: {answer:?}"
        );
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("UnavailableAbsoluteRoot")),
            "the incompleteness must name the undecided root: {answer:?}"
        );
    }

    /// The definitions the reference at `needle`'s `offset..offset+len` bytes
    /// resolves to, by full name.
    fn definitions_at(
        project: &BuiltInlineTestProject,
        source: &str,
        needle: &str,
        offset: usize,
        len: usize,
    ) -> Vec<String> {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let file = project.file("src/lib.rs");
        let start = source.find(needle).expect("needle") + offset;
        let outcome = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + len),
            }],
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        outcome[0]
            .0
            .definitions
            .iter()
            .map(|definition| definition.fq_name().to_string())
            .collect()
    }

    /// In edition 2018 and later a leading `::std` names the extern prelude's
    /// standard library, never the crate's own `mod std`. The head of the path
    /// is its own reference, and its root is chosen by its own spelling like
    /// any other head; it used to take the current module and look the token
    /// up there.
    #[test]
    #[hardwon(
        "#11265: review found a leading :: head reference bound a local module of the same name"
    )]
    fn the_head_of_an_absolute_path_selects_its_root_by_its_own_name() {
        const SOURCE: &str = "mod std { pub mod str { pub fn from_utf8() {} } }\nfn caller() { ::std::str::from_utf8(); }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        assert_eq!(
            definitions_at(&project, SOURCE, "::std::str", 2, "std".len()),
            Vec::<String>::new(),
            "the head names the extern crate, not the local module"
        );
        assert_eq!(
            definitions_at(&project, SOURCE, "::std::str", 7, "str".len()),
            Vec::<String>::new(),
            "the segment after an extern head is in the extern crate"
        );
        assert_eq!(
            definitions_at(&project, SOURCE, "from_utf8();", 0, "from_utf8".len()),
            Vec::<String>::new(),
            "the callee is in the extern crate"
        );
    }

    /// The edition 2015 counterpart: `::std` is a crate-root name, so the head
    /// does resolve to the crate's own `mod std`.
    #[test]
    #[hardwon(
        "#11265: review found a leading :: head reference bound a local module of the same name"
    )]
    fn in_edition_2015_the_head_of_an_absolute_path_is_a_crate_root_name() {
        const SOURCE: &str = "#![no_std]\nmod std { pub mod str { pub fn from_utf8() {} } }\nmod inner { pub fn caller() { ::std::str::from_utf8(); } }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        assert_eq!(
            definitions_at(&project, SOURCE, "::std::str", 2, "std".len()),
            vec!["app.std".to_owned()],
            "the head is a crate-root name"
        );
        assert_eq!(
            definitions_at(&project, SOURCE, "::std::str", 7, "str".len()),
            vec!["app.std.str".to_owned()],
        );
    }

    #[test]
    #[hardwon(
        "#14219: ABSOLUTE_ROOT_IMPORTS dropped Rust 2015 crate-root uses targeting `self` (such as `use self as std`, `use helper::{self as std}`, and `use dep as std`), returning Unavailable"
    )]
    fn in_edition_2015_crate_root_self_and_extern_dep_aliases_resolve_absolute_root() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
        };

        let lookup = |analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
                      project: &BuiltInlineTestProject,
                      source: &str| {
            let file = project.file("src/lib.rs");
            let start = source.find("::std::Foo").expect("needle") + "::std::".len();
            resolve_definition_batch_with_trace(
                analyzer,
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + "Foo".len()),
                }],
                file,
                std::sync::Arc::<str>::from(source),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
        };

        // 1. `use self as std;`: resolves completely and matches master's frozen provenance probe.
        const SELF_ROOT_ALIAS: &str =
            "pub struct Foo;\nuse self as std;\npub fn f(_: ::std::Foo) {}\n";
        let self_root_project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['.', 'other']\n\n[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("src/lib.rs", SELF_ROOT_ALIAS)
            .file(
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("other/src/lib.rs", "pub struct Bar;\n")
            .build();
        let self_root_analyzer = self_root_project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(self_root_analyzer.analyzer());
        let equiv = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self_root_analyzer
                .store()
                .expect("persisted store")
                .as_ref(),
        )
        .rust_request_path_readers_for_test();
        assert!(
            equiv.contains("app:lib std => (cfg=1 type_or_module=true binds=true)"),
            "expected matching crate-root import probe row: {equiv}"
        );
        let outcome = lookup(
            self_root_analyzer.analyzer(),
            &self_root_project,
            SELF_ROOT_ALIAS,
        );
        let names: Vec<String> = outcome[0]
            .0
            .definitions
            .iter()
            .map(|definition| definition.fq_name().to_string())
            .collect();
        assert_eq!(names, vec!["app.Foo".to_owned()], "{:#?}", outcome[0].0);
        assert_eq!(
            outcome[0].0.status,
            DefinitionLookupStatus::Resolved,
            "{:#?}",
            outcome[0].0
        );
        assert!(
            outcome[0].0.diagnostics.is_empty(),
            "{:#?}",
            outcome[0].0.diagnostics
        );

        // 2. `use my_dep as std;`: extern-dep alias targeting `crate::self` resolves completely.
        const EXTERN_ALIAS: &str =
            "extern crate my_dep;\nuse my_dep as std;\npub fn f(_: ::std::Foo) {}\n";
        let extern_project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['.', 'my_dep']\n\n[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n\n[dependencies]\nmy_dep = { path = 'my_dep' }\n",
            )
            .file("src/lib.rs", EXTERN_ALIAS)
            .file(
                "my_dep/Cargo.toml",
                "[package]\nname='my_dep'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("my_dep/src/lib.rs", "pub struct Foo;\n")
            .build();
        let extern_analyzer = extern_project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(extern_analyzer.analyzer());
        let outcome = lookup(extern_analyzer.analyzer(), &extern_project, EXTERN_ALIAS);
        let names: Vec<String> = outcome[0]
            .0
            .definitions
            .iter()
            .map(|definition| definition.fq_name().to_string())
            .collect();
        assert_eq!(names, vec!["my_dep.Foo".to_owned()], "{:#?}", outcome[0].0);
        assert_eq!(
            outcome[0].0.status,
            DefinitionLookupStatus::Resolved,
            "{:#?}",
            outcome[0].0
        );
        assert!(
            outcome[0].0.diagnostics.is_empty(),
            "{:#?}",
            outcome[0].0.diagnostics
        );

        // 3. `use helper::{self as std};`: matches master's frozen provenance probe and does not
        // return `UnavailableAbsoluteRoot`.
        const SELF_MODULE_ALIAS: &str = "mod helper { pub struct Foo; }\nuse helper::{self as std};\npub fn f(_: ::std::Foo) {}\n";
        let self_module_project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['.', 'other']\n\n[package]\nname='app'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("src/lib.rs", SELF_MODULE_ALIAS)
            .file(
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\nedition='2015'\n",
            )
            .file("other/src/lib.rs", "pub struct Bar;\n")
            .build();
        let self_module_analyzer =
            self_module_project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(self_module_analyzer.analyzer());
        let equiv = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self_module_analyzer
                .store()
                .expect("persisted store")
                .as_ref(),
        )
        .rust_request_path_readers_for_test();
        assert!(
            equiv.contains("app:lib std => (cfg=1 type_or_module=true binds=true)"),
            "expected matching crate-root import probe row: {equiv}"
        );
        let outcome = lookup(
            self_module_analyzer.analyzer(),
            &self_module_project,
            SELF_MODULE_ALIAS,
        );
        assert!(
            outcome[0]
                .0
                .diagnostics
                .iter()
                .all(|diag| diag.kind != "UnavailableAbsoluteRoot"),
            "resolved `use helper::{{self as std}}` must not return UnavailableAbsoluteRoot: {:#?}",
            outcome[0].0.diagnostics
        );
    }

    /// The dead-code half of the case above. The projection is incomplete
    /// with `UnmountedFile`, but the bucket abstains per candidate spelled by
    /// an unresolved reference (lane UP, 2026-09-17), and the unresolved
    /// reference here is `helper`, not `caller_one`, so the orphan's own
    /// declaration is still reported dead. What closes it is the file itself
    /// on the projection's input-failure channel from a crate-rows read
    /// (plan open item: the declaration-only half of DC-A).
    #[test]
    #[ignore = "finds real bug: an unmounted file's own declarations are reported dead; the bucket abstains per unresolved name, not per unmounted file"]
    fn an_unmounted_files_own_declarations_are_not_reported_dead() {
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        const ORPHAN: &str = "fn caller_one() { crate::helpers::helper(); }";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod helpers;")
            .file("src/helpers.rs", "pub fn helper() {}")
            .file("extra/orphan.rs", ORPHAN)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let report = crate::code_quality::report_dead_code_and_unused_abstraction_smells(
            &analyzer,
            crate::code_quality::ReportDeadCodeAndUnusedAbstractionSmellsParams {
                file_paths: vec!["extra/orphan.rs".to_owned()],
                ..Default::default()
            },
        )
        .report;
        assert!(
            report.contains("Skipped symbols"),
            "the dead-code bucket must abstain on an unmounted file's candidates: {report}"
        );
    }

    /// One import site answers once, however many times the crate being
    /// walked compiles the file it is written in.
    ///
    /// `src/shared.rs` is a module of `app/lib` and of `app/bin`, and a bin
    /// target depends on its own package's lib, so the bin crate's context
    /// reads two module rows for that one file. The two answer
    /// `use app::Thing;` differently by construction: from the bin's topology
    /// `app` names the lib, whose export inventory the unexpanded
    /// `generate!()` leaves open, and from the lib's own topology `app` names
    /// nothing at all, because a crate is not its own dependency. Each row
    /// used to push its own dead-end descriptor for the one candidate path
    /// that import site spells, so the selected context received two
    /// derivations of one path whose completions disagreed and rejected the
    /// publication. That is the store error Bifrost's own whole-workspace
    /// `usage_graph` raised.
    #[test]
    #[hardwon("77aab427cd16: one source import must not derive a duplicate dead end")]
    fn one_import_site_derives_one_dead_end_when_its_file_is_compiled_twice() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "generate!();\npub mod shared;\n")
            .file(
                "src/main.rs",
                "mod shared;\nfn main() { shared::use_it(); }\n",
            )
            .file(
                "src/shared.rs",
                "use app::Thing;\npub fn use_it() { let _ = Thing; }\n",
            )
            .build();
        assert_rust_workspace_graph_builds(&project, "one import site must derive one dead end");
    }

    /// The same answer when the two placements are in one crate.
    ///
    /// Owner decision of 2026-09-22 keyed `duplicate_placement` on the module
    /// path, so a file reached from two `mod` declarations is now two modules
    /// of one topology instead of a gap, which is the shape Bifrost's own
    /// `test-support/inline_project.rs` has in several libraries. `MODULES` is
    /// keyed on the blob and the file, not on the topology, so those two
    /// placements arrive at the crate context exactly as two topologies do;
    /// this pins that they combine into one dead end rather than two. The bin
    /// target makes the completions disagree, which is what turns a duplicate
    /// publication into the store error: from the bin `app` names the lib with
    /// an open inventory, and from the lib `app` names nothing.
    #[test]
    #[hardwon("80645bcc16c2: module placement identity must not duplicate a file import")]
    fn two_placements_of_one_file_in_one_crate_derive_one_dead_end() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "generate!();\npub mod alpha;\npub mod beta;\n")
            .file(
                "src/main.rs",
                "mod alpha;\nmod beta;\nfn main() { alpha::shared::use_it(); beta::shared::use_it(); }\n",
            )
            .file(
                "src/alpha.rs",
                "#[path = \"../test-support/shared.rs\"]\npub mod shared;\n",
            )
            .file(
                "src/beta.rs",
                "#[path = \"../test-support/shared.rs\"]\npub mod shared;\n",
            )
            .file(
                "test-support/shared.rs",
                "use app::Thing;\npub fn use_it() { let _ = Thing; }\n",
            )
            .build();
        assert_rust_workspace_graph_builds(
            &project,
            "two placements in one crate must derive one dead end",
        );
    }

    /// The scope of the reason above, which a reader must not widen by
    /// accident. A workspace that declares no Cargo target at all publishes one
    /// `detached` topology per Rust file by design; that is the model, not a
    /// gap, and the lexical route is what carries such a workspace. Making
    /// every file in it "unmounted" would turn the whole non-Cargo Rust surface
    /// into an abstention.
    #[test]
    #[hardwon("fef6e65216dc: Cargo-free workspaces remain answerable")]
    fn a_workspace_with_no_cargo_target_at_all_is_not_an_unmounted_file() {
        use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

        const CALLER: &str = "fn caller_one() { crate::helpers::helper(); }";
        let project = InlineTestProject::new()
            .file("helpers.rs", "pub fn helper() {}")
            .file("callers.rs", CALLER)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let file = project.file("callers.rs");
        let start = CALLER.find("helper()").expect("call site");
        let outcome = resolve_definition_batch_with_trace(
            &analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "helper".len()),
            }],
            file,
            std::sync::Arc::<str>::from(CALLER),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let answer = &outcome[0].0;
        assert!(
            !answer
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("unmounted_file(")),
            "no Cargo target exists to leave this file out of: {answer:?}"
        );
        assert_ne!(
            answer.status,
            DefinitionLookupStatus::Incomplete,
            "{answer:?}"
        );
    }

    /// Resolve the member of a Rust type-qualified path or of a method call on
    /// a receiver, at the analyzer boundary, and say which definitions it
    /// named. The member is the path's last segment after `::` or `.`.
    #[cfg(test)]
    fn qualified_member_definitions(
        files: &[(&str, &str)],
        caret_file: &str,
        path: &str,
    ) -> (
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus,
        Vec<String>,
    ) {
        let outcome = qualified_member_outcome(files, caret_file, path);
        let names = outcome
            .definitions
            .iter()
            .map(|unit| unit.short_name().to_owned())
            .collect();
        (outcome.status, names)
    }

    /// The whole definition outcome [`qualified_member_definitions`] reads.
    #[cfg(test)]
    fn qualified_member_outcome(
        files: &[(&str, &str)],
        caret_file: &str,
        path: &str,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome {
        let source = files
            .iter()
            .find(|(name, _)| *name == caret_file)
            .map(|(_, contents)| *contents)
            .expect("caret file");
        let member = path
            .rsplit(['.', ':'])
            .next()
            .expect("a qualified path has a member");
        let at = source.find(path).expect("the fixture spells the path")
            + path.rfind(member).expect("member position");
        outcome_at_bytes(files, caret_file, at, at + member.len())
    }

    /// The point answer for the identifier at `start..end` of `caret_file`.
    fn outcome_at_bytes(
        files: &[(&str, &str)],
        caret_file: &str,
        start: usize,
        end: usize,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_definition_batch_with_source;
        let mut project = InlineTestProject::new();
        for (name, contents) in files {
            project = project.file(*name, *contents);
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let source = files
            .iter()
            .find(|(name, _)| *name == caret_file)
            .map(|(_, contents)| *contents)
            .expect("caret file");
        let file = project.file(caret_file);
        resolve_definition_batch_with_source(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(end),
            }],
            file,
            std::sync::Arc::<str>::from(source),
        )
        .into_iter()
        .next()
        .expect("one request has one outcome")
    }

    /// The join's read is bounded by the subject, not by the crate's impls.
    ///
    /// The plan pin above proves the statement seeks
    /// the subject endpoint index on both subject columns. This proves
    /// what that buys: growing the crate from two trait implementations to
    /// forty-one leaves the request reading the same one row, and leaves the
    /// answer unchanged. One statement per qualifier value, and its rows are
    /// the subject's traits.
    #[test]
    fn the_trait_impl_join_reads_one_subject_however_many_impls_the_crate_holds() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        let mut rows = Vec::new();
        for unrelated in [1usize, 40] {
            let mut source = String::from(
                "struct Foo;\ntrait Trait {\n    fn frobnicate();\n}\nimpl Trait for Foo {}\n",
            );
            for ordinal in 0..unrelated {
                source.push_str(&format!(
                    "struct Other{ordinal};\nimpl Trait for Other{ordinal} {{}}\n"
                ));
            }
            source.push_str("\nfn bar() {\n    Foo::frobnicate();\n}\n");
            let project = InlineTestProject::new().file("t.rs", &source).build();
            let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
            super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer
                    .store()
                    .expect("the fixture builds a store")
                    .as_ref(),
            );
            let conn = store.conn.lock().expect("the fixture store lock");
            brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
            brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
            conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
            brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            let (blob, site): (i64, i64) = conn
                .query_row(
                    "SELECT bridge.blob_id,bridge.source_site FROM code_units unit
                     JOIN source_declaration_units declaration USING(blob_id,unit_key)
                     JOIN source_native_declaration_bridges bridge USING(blob_id,declaration_id)
                     WHERE unit.identifier='Foo'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("the subject has a native declaration");
            let topology: i64 = conn
                .query_row(
                    "SELECT summary_id FROM selected_rust_unit_summaries",
                    [],
                    |row| row.get(0),
                )
                .expect("one crate");
            let impls: i64 = conn
                .query_row("SELECT count(*) FROM rust_resolution_unit_summary_trait_endpoints_surface WHERE endpoint_role='subject' AND endpoint_state='resolved'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT 0,?1,'rust','rust','t.rs'", [blob]).unwrap();
            conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
            let read: i64 = conn
                .query_row(
                    &format!(
                        "SELECT count(*) FROM ({})",
                        brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::TRAIT_IMPLS_VISIBLE_AT
                    ),
                    rusqlite::params![
                        blob,
                        site,
                        topology,
                        "crate",
                        "t.rs",
                        0,
                        0,
                        rust_unit_summary_derivation_identity()
                    ],
                    |row| row.get(0),
                )
                .expect("the join reads its subject");
            drop(conn);
            let answer = self::qualified_member_definitions(
                &[("t.rs", source.as_str())],
                "t.rs",
                "Foo::frobnicate",
            );
            rows.push((unrelated, impls, read, answer));
        }
        eprintln!("trait-impl join reads (unrelated impls, table rows, rows read): {rows:?}");
        assert_eq!(
            (rows[0].1, rows[1].1),
            (2, 41),
            "the fixture must really grow the crate's impls: {rows:?}"
        );
        assert_eq!(
            rows[0].2, rows[1].2,
            "the join must read one subject's traits whatever else the crate implements: {rows:?}"
        );
        assert_eq!(rows[0].2, 1, "the subject implements one trait: {rows:?}");
        for (unrelated, _, _, answer) in &rows {
            assert_eq!(
                answer,
                &(
                    DefinitionLookupStatus::Resolved,
                    vec!["Trait.frobnicate".to_owned()]
                ),
                "the answer must not move with {unrelated} unrelated impls"
            );
        }
    }

    /// A method nothing indexed supplies is an open boundary, never a proved
    /// absence, in both call forms.
    ///
    /// A blanket `impl<T: Bound> Runner for T {}` leaves no crate row at all:
    /// `spelled_impl_header_path` has no nominal path for a type-parameter
    /// subject, so the lowering writes no `resolution_trait_implementations`
    /// row, and derivation writes neither a `rust_crate_trait_impls` row nor a
    /// `rust_crate_unresolved_trait_impls` row for it. A derive, a `Deref`
    /// target in an unindexed crate and an unindexed trait default are the
    /// same shape. The producer declares the member surface open for every
    /// qualified reference, and the answer is the boundary that declaration
    /// permits, as for `Host::ITEM`.
    #[test]
    #[hardwon("#18729: Rust implicit receiver wrapped an operational stop as UnsupportedSemantic")]
    fn implicit_receiver_step_cap_is_a_budget_stop() {
        use brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason;
        let mut source = String::from("struct Leaf; impl Leaf { fn run(&self) {} }\n");
        for index in 0..10 {
            let target = if index == 0 {
                "Leaf".to_owned()
            } else {
                format!("W{}", index - 1)
            };
            source.push_str(&format!("struct W{index}({target}); impl std::ops::Deref for W{index} {{ type Target = {target}; fn deref(&self) -> &{target} {{ &self.0 }} }}\n"));
        }
        source.push_str("fn caller(w: W9) { w.run(); }\n");
        let outcome = qualified_member_outcome(&[("t.rs", &source)], "t.rs", "w.run");
        let completion = &outcome
            .incomplete_evidence
            .as_ref()
            .expect("step cap must report incompleteness")
            .completion;
        assert!(
            matches!(completion, brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion::Incomplete(reasons)
            if reasons.iter().any(|reason| matches!(reason, ResolutionIncompleteReason::ReceiverBudgetExhausted(_)))),
            "{outcome:?}"
        );
    }

    #[test]
    #[hardwon(
        "#9300: an unrecorded Deref::Target read left w.run unresolved under the semi-naive worklist"
    )]
    #[hardwon("#9300: semi-naive rounds dropped clean references' obligations and cycle reasons")]
    fn a_method_the_indexed_rows_cannot_supply_is_an_open_boundary() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        let fixtures = [
            (
                "blanket receiver",
                "trait Bound {}\ntrait Runner {\n    fn run(&self) {}\n}\nimpl<T: Bound> Runner for T {}\nstruct Service;\nimpl Bound for Service {}\n\nfn caller(service: Service) {\n    service.run();\n}\n",
                "service.run",
            ),
            (
                "blanket where-clause",
                "trait Bound {}\ntrait Runner {\n    fn run(&self) {}\n}\nimpl<T> Runner for T where T: Bound {}\nstruct Service;\nimpl Bound for Service {}\n\nfn caller(service: Service) {\n    service.run();\n}\n",
                "service.run",
            ),
            (
                "blanket type-qualified",
                "trait Bound {}\ntrait Runner {\n    fn run(&self) {}\n}\nimpl<T: Bound> Runner for T {}\nstruct Service;\nimpl Bound for Service {}\n\nfn caller(service: Service) {\n    Service::run(&service);\n}\n",
                "Service::run",
            ),
            (
                "derive",
                "#[derive(Clone)]\nstruct Service;\n\nfn caller(service: Service) {\n    service.clone();\n}\n",
                "service.clone",
            ),
            (
                "type-qualified deref",
                "struct Item;\nimpl Item { fn run(&self) {} }\nstruct Wrapper(Item);\nimpl std::ops::Deref for Wrapper { type Target = Item; fn deref(&self) -> &Item { &self.0 } }\nfn caller(w: Wrapper) { Wrapper::run(&w); }\n",
                "Wrapper::run",
            ),
            (
                "raw pointer deref",
                "struct Item;\nimpl Item { fn run(&self) {} }\nstruct Wrapper(Item);\nimpl std::ops::Deref for Wrapper { type Target = Item; fn deref(&self) -> &Item { &self.0 } }\nfn caller(w: *const Wrapper) { w.run(); }\n",
                "w.run",
            ),
            (
                "unindexed deref target",
                "struct Inner;\nimpl Inner {\n    fn run(&self) {}\n}\nstruct Service {\n    inner: Inner,\n}\nimpl std::ops::Deref for Service {\n    type Target = external::Item;\n    fn deref(&self) -> &external::Item {\n        unimplemented!()\n    }\n}\n\nfn caller(service: Service) {\n    service.run();\n}\n",
                "service.run",
            ),
            (
                "unindexed trait default",
                "use std::fmt::Write;\nstruct Service;\nimpl Write for Service {\n    fn write_str(&mut self, _: &str) -> std::fmt::Result {\n        Ok(())\n    }\n}\n\nfn caller(mut service: Service) {\n    service.write_char('a');\n}\n",
                "service.write_char",
            ),
        ];
        for (label, source, path) in fixtures {
            let outcome = qualified_member_outcome(&[("t.rs", source)], "t.rs", path);
            assert_eq!(
                (outcome.status, outcome.definitions.len()),
                (
                    // A proven built-in derive supplies `clone` as the exact
                    // standard trait item (#11325), so "derive" is a boundary.
                    // The blanket method call can reach the workspace trait's
                    // own body, so it is not a boundary claim (#16731).
                    if matches!(
                        label,
                        "blanket receiver"
                            | "blanket where-clause"
                            | "unindexed deref target"
                            | "raw pointer deref"
                    ) {
                        DefinitionLookupStatus::Incomplete
                    } else {
                        DefinitionLookupStatus::UnresolvableImportBoundary
                    },
                    0,
                ),
                "{label}: {outcome:?}"
            );
        }
        let deref = [(
            "t.rs",
            "struct Item;\nimpl Item { fn run(&self) {} }\nstruct Wrapper(Item);\nimpl std::ops::Deref for Wrapper { type Target = Item; fn deref(&self) -> &Item { &self.0 } }\nfn caller(w: Wrapper) { w.run(); }\n",
        )];
        let _ =
            brokk_bifrost_analysis::analyzer::resolution::assert_full_typed_round_parity_for_test(
                || {
                    let answer = qualified_member_outcome(&deref, "t.rs", "w.run");
                    (
                        answer.status,
                        answer
                            .definitions
                            .iter()
                            .map(|definition| definition.fq_name())
                            .collect::<Vec<_>>(),
                        answer
                            .diagnostics
                            .iter()
                            .map(|diagnostic| {
                                (
                                    diagnostic.kind.clone(),
                                    diagnostic.message.clone(),
                                    diagnostic.claim.clone(),
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                },
            );
        let outcome = qualified_member_outcome(&deref, "t.rs", "w.run");
        let full_pass =
            brokk_bifrost_analysis::analyzer::resolution::with_full_typed_pass_for_test(|| {
                qualified_member_outcome(&deref, "t.rs", "w.run")
            });
        assert_eq!(outcome.status, full_pass.status);
        assert_eq!(
            outcome
                .definitions
                .iter()
                .map(|definition| (definition.kind(), definition.fq_name()))
                .collect::<Vec<_>>(),
            full_pass
                .definitions
                .iter()
                .map(|definition| (definition.kind(), definition.fq_name()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            outcome
                .diagnostics
                .iter()
                .map(|diagnostic| (&diagnostic.kind, &diagnostic.message, &diagnostic.claim))
                .collect::<Vec<_>>(),
            full_pass
                .diagnostics
                .iter()
                .map(|diagnostic| (&diagnostic.kind, &diagnostic.message, &diagnostic.claim))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "{outcome:?}"
        );
        assert_eq!(
            outcome
                .definitions
                .iter()
                .map(|definition| definition.fq_name())
                .collect::<Vec<_>>(),
            vec!["Item.run"]
        );
    }

    /// The reverse half: the impl item and the other trait's default each see
    /// the tied call as a usage they cannot prove.
    #[test]
    fn an_impl_item_tie_is_an_unproven_usage_of_each_candidate() {
        const TIED: &str = "struct Service;\ntrait One {\n    fn run(&self);\n}\ntrait Two {\n    fn run(&self) {}\n}\nimpl One for Service {\n    fn run(&self) {}\n}\nimpl Two for Service {}\n\nfn caller(service: Service) {\n    service.run();\n}\n";
        for (line, symbol) in [(9, "Service.run"), (6, "Two.run")] {
            assert_one_unproven_usage(&scan_usages_at(TIED, line), symbol, 14);
        }
    }

    /// Scan the usages of the declaration at one line of a one-file fixture.
    #[cfg(test)]
    fn scan_usages_at(source: &str, line: usize) -> crate::searchtools::ScanUsagesResult {
        use crate::searchtools::{
            ScanUsagesByLocationParams, ScanUsagesTarget, scan_usages_by_location,
        };
        let project = InlineTestProject::new().file("t.rs", source).build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        scan_usages_by_location(
            workspace.analyzer(),
            ScanUsagesByLocationParams {
                targets: vec![ScanUsagesTarget {
                    path: "t.rs".to_owned(),
                    line,
                    column: None,
                    symbol: None,
                }],
                include_tests: true,
                paths: None,
                include_same_owner: true,
            },
        )
    }

    /// The call as an unproven usage of `symbol`: not a proven usage, and not
    /// a verified absence.
    #[cfg(test)]
    fn assert_one_unproven_usage(
        result: &crate::searchtools::ScanUsagesResult,
        symbol: &str,
        call_line: usize,
    ) {
        assert_eq!(result.results.len(), 1, "{symbol}: {result:#?}");
        let entry = &result.results[0];
        assert_eq!(entry.symbol.as_deref(), Some(symbol), "{result:#?}");
        assert_eq!(
            (
                entry.status,
                entry.total_hits,
                entry.unproven_hits,
                entry
                    .unproven_files
                    .iter()
                    .flat_map(|file| file.hits.iter().map(|hit| hit.line))
                    .collect::<Vec<_>>(),
            ),
            (
                crate::searchtools::ScanUsagesStatus::UnverifiedAbsent,
                Some(0),
                Some(1),
                vec![call_line],
            ),
            "{symbol}: the call is an unproven usage: {entry:#?}"
        );
    }

    /// The reverse half of the E0034 test above: each of the two tied trait
    /// methods sees the call as a usage it cannot prove, never as a proven
    /// one, because the call binds neither.
    #[test]
    fn a_tied_method_call_is_an_unproven_usage_of_each_trait_method() {
        const TIED: &str = "struct Service;\ntrait One {\n    fn run(&self) {}\n}\ntrait Two {\n    fn run(&self) {}\n}\nimpl One for Service {}\nimpl Two for Service {}\n\nfn caller(service: Service) {\n    service.run();\n}\n";
        for (line, symbol) in [(3, "One.run"), (6, "Two.run")] {
            assert_one_unproven_usage(&scan_usages_at(TIED, line), symbol, 12);
        }
    }

    /// The reverse half of the open-boundary test: a trait default's usages are
    /// not a verified absence while a blanket impl may lend the default to the
    /// receiver of a call that names it.
    #[test]
    fn a_blanket_impl_call_is_an_unproven_usage_of_the_trait_default() {
        const BLANKET: &str = "trait Bound {}\ntrait Runner {\n    fn run(&self) {}\n}\nimpl<T: Bound> Runner for T {}\nstruct Service;\nimpl Bound for Service {}\n\nfn caller(service: Service) {\n    service.run();\n}\n";
        assert_one_unproven_usage(&scan_usages_at(BLANKET, 3), "Runner.run", 10);
    }

    /// The receiver form of the test above: a trait default method's usages
    /// reach a method call on a value whose type implements the trait with an
    /// empty impl body. The forward answer is the typed member route's, and a
    /// reverse scan confirms each candidate with that same forward answer.
    #[test]
    fn a_trait_default_methods_usages_reach_the_receiver_call_site() {
        use crate::searchtools::{
            ScanUsagesByLocationParams, ScanUsagesTarget, scan_usages_by_location,
        };
        const ONE: &str = "struct Foo;\ntrait Trait {\n    fn frobnicate(&self) {}\n}\nimpl Trait for Foo {}\n\nfn bar(foo: Foo) {\n    foo.frobnicate();\n}\n";
        let project = InlineTestProject::new().file("t.rs", ONE).build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let result = scan_usages_by_location(
            workspace.analyzer(),
            ScanUsagesByLocationParams {
                targets: vec![ScanUsagesTarget {
                    path: "t.rs".to_owned(),
                    line: 3,
                    column: None,
                    symbol: None,
                }],
                include_tests: true,
                paths: None,
                include_same_owner: true,
            },
        );
        assert_eq!(result.summary.found, 1, "{result:#?}");
        let entry = &result.results[0];
        assert_eq!(entry.symbol.as_deref(), Some("Trait.frobnicate"));
        assert!(entry.completion.is_complete(), "{entry:#?}");
        assert_eq!(entry.total_hits, Some(1), "{entry:#?}");
        let hits = &entry.files[0].hits;
        assert_eq!(
            (entry.files[0].path.as_str(), hits[0].line),
            ("t.rs", 8),
            "the trait default's one usage is the receiver call: {entry:#?}"
        );
    }

    #[test]
    fn rust_supertrait_callable_reverse_reaches_trait_body_self() {
        let source = "trait Base {\n    fn base();\n}\ntrait Mid: Base {}\ntrait Sub: Mid {\n    fn caller() { Self::base(); }\n}\n";
        let result = scan_usages_at(source, 2);
        assert_eq!(result.summary.found, 1, "{result:#?}");
        let entry = &result.results[0];
        assert_eq!(entry.symbol.as_deref(), Some("Base.base"));
        assert_eq!(entry.total_hits, Some(1), "{entry:#?}");
        let lines = entry
            .files
            .iter()
            .flat_map(|file| file.hits.iter().map(|hit| hit.line))
            .collect::<Vec<_>>();
        assert_eq!(lines, [6], "{entry:#?}");
    }

    #[test]
    fn rust_supertrait_callable_reverse_reaches_generic_receiver() {
        let source = "trait Base {\n    fn base(&self);\n}\ntrait Mid: Base {}\ntrait Sub: Mid {}\nfn caller<T: Sub>(value: T) {\n    value.base();\n}\n";
        let result = scan_usages_at(source, 2);
        assert_eq!(result.summary.found, 1, "{result:#?}");
        let entry = &result.results[0];
        assert_eq!(entry.symbol.as_deref(), Some("Base.base"));
        assert_eq!(entry.total_hits, Some(1), "{entry:#?}");
        let lines = entry
            .files
            .iter()
            .flat_map(|file| file.hits.iter().map(|hit| hit.line))
            .collect::<Vec<_>>();
        assert_eq!(lines, [7], "{entry:#?}");
    }

    #[test]
    #[hardwon("#2767: an extern alias in an included member keeps its crate-root route")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn crate_point_root_extern_alias_is_visible_in_include_member() {
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='demo'\nversion='0.1.0'\nedition='2024'\n[dependencies]\ndep={path='dep'}\n")
            .file("src/lib.rs", "extern crate dep as tk; mod host { include!(\"generated.rs\"); }")
            .file("src/generated.rs", "fn generated() { tk::target(); }")
            .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.1.0'\nedition='2024'\n")
            .file("dep/src/lib.rs", "pub fn target() {}")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.read_conn_for_workspace(&Default::default()).unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let topology: i64 = conn
            .query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name='demo'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let aliases = conn.prepare("SELECT imported_name,bound_name,native_scope,is_extern_crate FROM source_rust_import_targets").unwrap().query_map([], |row| Ok((row.get::<_,Option<String>>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,Option<i64>>(2)?,row.get::<_,bool>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let targets = conn
            .prepare(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::DEPENDENCY.as_str())
            .unwrap()
            .query_map(
                rusqlite::params![topology, "tk", rust_unit_summary_derivation_identity()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            targets.len(),
            1,
            "root extern alias must reach its dependency: {aliases:?}"
        );
        drop(conn);

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;
        let file = project.file("src/generated.rs");
        let source = "fn generated() { tk::target(); }";
        let start = source.find("target").unwrap();
        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + "target".len()),
        };
        let result = resolve_definition_batch_with_trace(
            analyzer.analyzer(),
            vec![request],
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert_eq!(
            result[0].0.status,
            DefinitionLookupStatus::Resolved,
            "{:?}",
            result[0].0
        );
    }

    /// The textual-macro climb reads a file's whole ancestry in one
    /// statement: the file that declares each module on the way to the crate
    /// root, with the byte of its `mod` item, and the host of an included
    /// file, with the byte of its `include!`. It used to ask one file at a
    /// time, twice (declarers and include hosts), and found each declaring
    /// container by scanning every container of the crate for the one whose
    /// path spelled the child's with one more segment; the recursion now seeks
    /// the declaring container's source rows on the child's recorded parent.
    /// Pinned on a populated store under both statistics states, with the
    /// answer each file gives.
    #[test]
    #[hardwon("53b66d27a224: macro ancestry reads were repeated for each reference")]
    fn macro_walk_ancestry_reads_every_parent_in_one_statement() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let lib = "macro_rules! shout { () => {} }\npub mod inner;\n";
        let inner = "pub mod deep;\npub mod host { include!(\"table.rs\"); }\n";
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='climb'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", lib)
            .file("src/inner.rs", inner)
            .file("src/inner/deep.rs", "pub fn g() {}\n")
            .file("src/table.rs", "pub fn t() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        // The walk reads the selected mounts; stage each summary member's file as
        // one mount, the way a selected operation does.
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) SELECT row_number() OVER(),blob_id,'rust',rel_path FROM (SELECT DISTINCT member.blob_id,member.rel_path FROM selected_rust_unit_summaries AS units CROSS JOIN main.resolution_unit_summary_members AS member ON member.summary_id=units.summary_id)", []).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let parents: Vec<(String, String, Option<String>)> = conn
            .prepare("SELECT placement.module_path, member.rel_path, placement.parent_module_path
             FROM selected_rust_unit_summaries AS units
             CROSS JOIN temp.rust_unit_summary_placements AS placement
              ON placement.summary_id=units.summary_id
             CROSS JOIN main.resolution_unit_summary_members AS member
              ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
             ORDER BY placement.module_path, member.rel_path")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let row = |container: &str, file: &str, parent: Option<&str>| {
            (
                container.to_owned(),
                file.to_owned(),
                parent.map(str::to_owned),
            )
        };
        assert_eq!(
            parents,
            [
                row("crate", "src/lib.rs", None),
                row("crate::inner", "src/inner.rs", Some("crate")),
                row(
                    "crate::inner::deep",
                    "src/inner/deep.rs",
                    Some("crate::inner")
                ),
                row("crate::inner::host", "src/inner.rs", Some("crate::inner")),
                row("crate::inner::host", "src/table.rs", Some("crate::inner")),
            ]
        );
        let declared = |source: &str, item: &str| source.find(item).unwrap() as i64;
        let edge = |child: &str, parent: &str, position: i64| {
            (child.to_owned(), parent.to_owned(), position)
        };
        let lib_inner = edge("src/inner.rs", "src/lib.rs", declared(lib, "pub mod inner"));
        let text = |value: &str| Value::Text(value.to_owned());
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (file, expected) in [
                ("src/lib.rs", vec![]),
                ("src/inner.rs", vec![lib_inner.clone()]),
                (
                    "src/inner/deep.rs",
                    vec![
                        lib_inner.clone(),
                        edge("src/inner/deep.rs", "src/inner.rs", 0),
                    ],
                ),
                (
                    "src/table.rs",
                    vec![
                        lib_inner.clone(),
                        edge("src/table.rs", "src/inner.rs", declared(inner, "include!")),
                    ],
                ),
            ] {
                let requested = serde_json::json!([file]).to_string();
                let mut answer = conn
                    .prepare_cached(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::MACRO_WALK_ANCESTRY)
                    .unwrap()
                    .query_map([&requested], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                answer.sort();
                assert_eq!(answer, expected, "{state:?} {file}");
                // Two files at once answer the union of their ancestries.
                let pair = serde_json::json!([file, "src/table.rs"]).to_string();
                let both = conn
                    .prepare_cached(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::MACRO_WALK_ANCESTRY)
                    .unwrap()
                    .query_map([&pair], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                    .unwrap();
                let union = expected
                    .iter()
                    .cloned()
                    .chain([
                        lib_inner.clone(),
                        edge("src/table.rs", "src/inner.rs", declared(inner, "include!")),
                    ])
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(both, union, "{state:?} {file} with src/table.rs");
                let mut pin = pinned_queries()
                    .into_iter()
                    .find(|pin| pin.name == "rust_macro_walk_ancestry")
                    .expect("the climb is a registered pin");
                pin.params = vec![text(&requested)];
                let plan = explain_pin(&conn, &pin);
                assert!(
                    // The shared walk seeks container rows by summary and canonical path.
                    plan.iter().any(|step| step.contains(
                        "SEARCH parent USING PRIMARY KEY (summary_id=? AND container_path=?)"
                    )),
                    "{state:?} {file}: the declaring container is not sought: {plan:?}"
                );
                // The recursion scans only its requested files and its own
                // queue.
                assert!(
                    !plan.iter().any(|step| (step.contains("SCAN")
                        && !step.starts_with("SCAN requested")
                        && step != "SCAN climb")
                        || step.contains("AUTOMATIC")),
                    "{state:?} {file}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn point_target_walk_closes_long_cycles_without_revisiting_each_depth() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        // Each module re-exports the next. All 70 are reachable, including
        // those beyond the former depth cap; the last closes the cycle.
        let source = (0..70)
            .map(|index| {
                format!(
                    "pub mod m{index} {{ pub use crate::m{}::*; }}\n",
                    (index + 1) % 70
                )
            })
            .collect::<String>();
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='cycle'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let topology: i64 = conn
            .query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name='cycle'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let sql = format!(
            "{} SELECT module_path FROM targets",
            brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::POINT_TARGETS_SQL_FOR_TEST
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let modules = conn
                .prepare(&sql)
                .unwrap()
                .query_map(
                    rusqlite::params![
                        topology,
                        "crate::m0",
                        "type",
                        "Absent",
                        topology,
                        "crate::m0"
                    ],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let distinct = modules
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            let expected = (0..70)
                .map(|index| format!("crate::m{index}"))
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                distinct, expected,
                "{state:?}: every reachable module contributes inventory"
            );
            assert!(
                modules.len() <= 71,
                "{state:?}: cycle repeats targets: {modules:?}"
            );
        }
    }

    #[test]
    fn rust_crate_point_queries_have_populated_plan_pins() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='point'\nversion='0.1.0'\nedition='2021'\n")
            .file("src/main.rs", "fn main() {}")
            .file("src/lib.rs", "mod inner; use inner::Thing as Alias; use inner::*; pub fn make() -> Alias { Alias }")
            .file("src/inner.rs", "pub struct Thing; pub struct Other;")
            .file("src/edited.rs", "mod inner; use inner::Other as Renamed; use inner::*; pub fn make() -> Renamed { Renamed }")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let (topology, key, blob): (i64, Vec<u8>, i64) = conn.query_row("SELECT summary_id,crate_key,blob_id FROM selected_rust_placement_sources WHERE container_path='crate' AND rel_path='src/lib.rs'", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
        let summary_id: i64 = conn
            .query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries WHERE unit_key=?1",
                [&key],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')", [blob]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let (target_blob, target_site): (i64, i64) = conn.query_row(
            "SELECT member.blob_id,dense.dense_id FROM rust_resolution_unit_summary_exports_surface export JOIN resolution_unit_summary_members member ON member.summary_id=export.summary_id AND member.member_ordinal=export.declaration_member_ordinal JOIN temp.surface_dense dense ON dense.blob_id=member.blob_id AND dense.id_space=0 AND dense.surface_ordinal=export.declaration_site_surface_ordinal WHERE export.summary_id=?1 AND export.module_path='crate::inner' AND export.namespace='type' AND export.name='Thing' AND export.origin='declaration'",
            [topology], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
        let target_blob_oid: String = conn
            .query_row(
                "SELECT blob_oid FROM blobs WHERE id=?1",
                [target_blob],
                |row| row.get(0),
            )
            .unwrap();
        let edited_blob: i64 = conn
            .query_row(
                "SELECT blobs.id FROM selected_workspace_file_versions AS files
             JOIN blobs ON blobs.lang=files.lang AND blobs.blob_oid=files.blob_oid
             WHERE files.lang='rust' AND files.rel_path='src/edited.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let blob_oid: String = conn
            .query_row("SELECT blob_oid FROM blobs WHERE id=?1", [blob], |row| {
                row.get(0)
            })
            .unwrap();
        let scope_keys: Vec<[u8; 32]> = conn
            .prepare("SELECT unit_key FROM selected_rust_unit_summaries ORDER BY unit_key")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(scope_keys.len() > 1);
        let scope_keys_json = serde_json::to_string(
            &scope_keys
                .iter()
                .map(|key| {
                    brokk_bifrost_store::analyzer::store::resolution_lexical::hex_digest(*key)
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let int = Value::Integer;
        let text = |value: &str| Value::Text(value.to_owned());
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, sql) in [
                (
                    "macro_gated_unmounted_file",
                    brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::MACRO_GATED_UNMOUNTED_FILE_SQL_FOR_TEST,
                ),
                (
                    "inactive_cfg_unmounted_file",
                    brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::INACTIVE_CFG_UNMOUNTED_FILE_SQL_FOR_TEST,
                ),
            ] {
                let explain = format!("EXPLAIN QUERY PLAN {sql}");
                let mut statement = conn.prepare(&explain).unwrap();
                let plan = statement
                    .query_map(["src/lib.rs"], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("{state:?} {name}: {plan:?}");
                for scanned_table in [
                    "resolution_unit_summary_placements",
                    "rust_resolution_unit_summary_placement_attributes_surface",
                    "resolution_unit_summary_containers",
                    "resolution_unit_summary_members",
                    "rust_resolution_unit_summary_gaps",
                    "SCAN parent",
                    "SCAN member",
                    "SCAN gap",
                ] {
                    assert!(
                        !plan.iter().any(|step| {
                            step.starts_with("SCAN ") && step.contains(scanned_table)
                        }),
                        "{state:?} {name} scans {scanned_table}: {plan:?}"
                    );
                }
            }
            let scope_pins = [
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::PinnedQuery {
                    name: "rust_scope_detached_summary".to_owned(),
                    sql: DETACHED_SCOPE_CRATES.to_owned(),
                    params: vec![text(&scope_keys_json)],
                },
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::PinnedQuery {
                    name: "rust_scope_dependency_closure".to_owned(),
                    sql: CLOSURE_SCOPE_MOUNTS.to_owned(),
                    params: vec![text(&scope_keys_json)],
                },
            ];
            for pin in &scope_pins {
                let plan = explain_pin(&conn, pin);
                eprintln!("{state:?} {}: {plan:?}", pin.name);
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")),
                    "{state:?} {} uses an automatic index: {plan:?}",
                    pin.name
                );
                assert!(
                    plan.iter().any(|step| {
                        step.contains("SEARCH")
                            && step.contains(if pin.name == "rust_scope_dependency_closure" {
                                "selected_rust_unit_closure_summary"
                            } else {
                                "selected_rust_unit_summaries_key"
                            })
                    }),
                    "{state:?} {} must use selected shared unit versions: {plan:?}",
                    pin.name
                );
                assert!(
                    plan.iter().all(|step| {
                        !step.contains("rust_crate_dependencies")
                            && !step.contains("rust_crate_container_sources")
                    }),
                    "{state:?} {} must read summary dependencies and members: {plan:?}",
                    pin.name
                );
                if pin.name == "rust_scope_dependency_closure" {
                    assert!(
                        plan.iter().any(|step| {
                            step.contains("SEARCH closure USING")
                                && step.contains("selected_rust_unit_closure_summary")
                                && step.contains("root_unit_key=?")
                        }),
                        "{state:?} closure mounts must seek the materialized root rows: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|step| {
                            step.contains("SEARCH members USING PRIMARY KEY (summary_id=?)")
                        }),
                        "{state:?} closure mounts must seek selected summary members: {plan:?}"
                    );
                }
            }
            for mut pin in pinned_queries().into_iter().filter(|pin| {
                pin.name.starts_with("rust_point_")
                    || pin.name.starts_with("rust_published_")
                    || matches!(
                        pin.name.as_str(),
                        "rust_certified_macro_module_prefix"
                            | "rust_local_owner_chain"
                            | "rust_certified_local_macro_module_prefix"
                            | "rust_local_glob_import_scopes"
                    )
            }) {
                pin.params = match pin.name.as_str() {
                    "rust_point_macro_import_target_range" => vec![int(blob)],
                    "rust_point_boundary_import_names" => vec![int(0), int(0)],
                    "rust_point_imported_macro_definition" => {
                        vec![text("src/lib.rs"), int(0), text("Macro")]
                    }
                    "rust_point_demand_modules" => {
                        vec![int(blob), text("src/lib.rs"), text(&format!("[{topology}]"))]
                    }
                    "rust_point_demand_export_node" => vec![int(blob), int(0)],
                    "rust_point_demand_reverse_export_names" => {
                        vec![int(target_blob), int(target_site), text("type"), int(0)]
                    }
                    "rust_point_demand_overlay_exports" => {
                        vec![int(topology), text("crate"), text("type")]
                    }
                    "rust_point_demand_prefix_modules" => vec![int(0), int(0), int(topology)],
                    "rust_point_unresolved_trait_impl_files" => vec![
                        text("Unbound"),
                        rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                    ],
                    "rust_point_summary_importing_files" => {
                        vec![text(&target_blob_oid), text("src/inner.rs")]
                    }
                    "rust_point_selected_macro_item_unit" => vec![
                        int(0),
                        Value::Null,
                        Value::Null,
                        int(brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::semantic_role_code(
                            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweredSemanticRole::Definition,
                        )),
                    ],
                    "rust_point_prefix_spellings" => vec![text("[[0,0]]")],
                    "rust_point_naming" => vec![text("src/lib.rs")],
                    "rust_point_workspace_access_roots" => vec![int(blob)],
                    "rust_point_overlay_import_targets" => vec![int(blob), int(0)],
                    "rust_point_file_blob"
                    | "rust_point_gap_details"
                    | "rust_point_macro_hosts"
                    | "rust_point_macro_gated_unmounted_file" => {
                        vec![text("src/lib.rs")]
                    }
                    "rust_point_access_placements"
                    | "rust_point_access_reference_placements" => {
                        vec![Value::Blob(key.clone()), int(blob), Value::Null]
                    }
                    "rust_point_access_memberships" => {
                        vec![Value::Blob(key.clone()), int(blob)]
                    }
                    "rust_point_access_visibility" => vec![
                        int(topology),
                        text("crate"),
                        int(topology),
                        text("crate"),
                        text("private"),
                        Value::Null,
                    ],
                    "rust_point_crate" | "rust_point_cfg" => vec![Value::Blob(key.clone())],
                    "rust_point_module_placements" => vec![int(blob), text("crate")],
                    "rust_point_file_crates" => vec![int(blob), text("src/lib.rs")],
                    "rust_point_scopes" => vec![int(blob), int(0)],
                    "rust_point_import_inventory" => vec![int(blob)],
                    "rust_point_modules" => vec![int(summary_id)],
                    "rust_point_summary_has_unresolved_import_gaps" => vec![int(topology)],
                    "rust_point_consulted_unresolved_import_gaps" => vec![
                        int(topology),
                        text("crate"),
                        text("Alias"),
                        text("value"),
                        int(blob),
                        int(0),
                        int(1),
                        int(0),
                        text("[\"public\",\"crate\"]"),
                    ],
                    "rust_point_named" => vec![
                        int(topology),
                        text("crate"),
                        int(blob),
                        int(0),
                        text("Alias"),
                        text("type"),
                        int(blob),
                    ],
                    "rust_point_globs" => vec![int(topology), text("crate"), int(blob), int(0)],
                    "rust_point_glob_shadowed_by_explicit_import" => vec![
                        int(topology),
                        text("crate"),
                        int(blob),
                        int(0),
                        int(1),
                        text("type"),
                        text("Alias"),
                        int(1),
                        int(blob),
                    ],
                    "rust_point_unconditional_type_import_shadows_glob" => {
                        vec![int(blob), int(0), text("Alias")]
                    }
                    "rust_point_topology_prelude" | "rust_point_topology_extern_prelude_open" => {
                        vec![int(topology)]
                    }
                    "rust_point_dependency" => vec![
                        int(topology),
                        text("point"),
                        rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                    ],
                    "rust_point_dependency_boundary" => vec![text("point")],
                    "rust_point_import_root_name" => vec![int(blob), int(0), text("Thing")],
                    "rust_published_macro_prelude" => vec![int(topology),text("crate"),text("macro"),text("helper"),int(topology),text("crate")],
                    "rust_published_open_inventory"
                    | "rust_published_open_inventory_with_consulted_units" => {
                        vec![int(topology), text("crate"), text("type"), text("Thing"), int(topology), text("crate")]
                    }
                    "rust_point_unindexed_scope" => {
                        vec![int(topology), text("crate::inner"), text("macro"), text("helper"), int(topology), text("crate")]
                    }
                    "rust_point_open_route" => {
                        vec![int(topology), text("crate"), text("inner")]
                    }
                    "rust_point_binding_target_topology" => vec![text(&crate::analyzer::canonical_hash::lower_hex_string(key.as_slice().try_into().unwrap()))],
                    "rust_point_binding_inventory" => vec![
                        int(topology), text("crate"), text("type"), text("Renamed"), int(0), int(0),
                    ],
                    "rust_point_unknown_import_inventory" => vec![
                        int(topology), text("crate"), text("Renamed"), text("type"), int(0), int(0),
                    ],
                    "rust_published_module_prefix" | "rust_published_binding_exact" => vec![
                        int(topology),
                        text("crate"),
                        text("type"),
                        text("Thing"),
                        int(topology),
                        text("crate"),
                    ],
                    "rust_certified_macro_module_prefix" => vec![
                        int(topology),
                        text("crate"),
                        text("type"),
                        text("inner"),
                        int(topology),
                        text("crate"),
                    ],
                    "rust_point_parent" => vec![int(topology), text("crate::inner")],
                    "rust_point_container_declaration" => {
                        vec![int(topology), text("crate::inner")]
                    }
                    "rust_point_anchored_import_binds" => vec![int(0), text("Alias")],
                    "rust_published_root_reexport" => vec![int(topology), text("crate"), text("type"), text("Alias"), int(topology), text("crate")],
                    "rust_point_module_import_prefix_starts" => vec![int(topology), text("crate"), int(blob), int(0), text("alias"), text("type"), int(blob)],
                    "rust_point_generated_surface_prefix"
                    | "rust_point_generated_surface_module_prefix"
                    | "rust_point_generated_surface_module_declaration_prefix" => {
                        vec![int(0), text("Thing")]
                    }
                    "rust_point_generated_surface_source_module_prefix" => {
                        vec![int(blob), text("Thing"), text("src/lib.rs")]
                    }
                    "rust_point_active_placed_modules" => vec![
                        int(brokk_bifrost_analysis::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                            brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(
                                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedPlacementBoundary))),
                        text("[[0,null]]"),
                    ],
                    "rust_point_placement_terminal_node" => vec![text(&format!("[[0,0,{blob},\"00\"]]"))],
                    "rust_point_derive_helper_conditions" => vec![
                        int(3),
                        text("[[0,null]]"),
                        int(brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                            brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(
                                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
                            ),
                        )),
                        int(brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                            brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(
                                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedPlacementBoundary,
                            ),
                        )),
                    ],
                    "rust_point_external_binding" => vec![
                        int(topology), text("crate::inner"), text("type"), text("Thing"), int(topology), text("crate"),
                        int(brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::namespace_code(brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type)),
                    ],
                    "rust_published_export" | "rust_published_module_export" => vec![
                        int(topology),
                        text("crate::inner"),
                        text("type"),
                        text("Thing"),
                        int(topology),
                        text("crate"),
                    ],
                    "rust_published_macro_own_binding_complete" => {
                        vec![int(topology), text("crate::inner"), text("Thing")]
                    }
                    "rust_published_macro_local_binding_complete" => {
                        vec![int(topology), text("crate"), int(blob), int(0), text("Thing")]
                    }
                    "rust_published_macro_local_owner_unblocked" => vec![
                        int(topology),
                        text("crate"),
                        int(blob),
                        int(0),
                        text("Thing"),
                        text(r#"["std","Thing"]"#),
                    ],
                    "rust_local_owner_chain" => {
                        vec![int(topology), text("crate"), int(blob), int(0)]
                    }
                    "rust_certified_local_macro_module_prefix" => {
                        vec![int(topology), int(0), text("inner"), text("crate")]
                    }
                    "rust_local_glob_import_scopes" => vec![
                        int(topology),
                        text("crate"),
                        text("src/lib.rs"),
                        int(0),
                        text(r#"["inner"]"#),
                    ],
                    "rust_published_macro_prelude_complete" => {
                        vec![int(topology), text("Thing")]
                    }
                    "rust_point_definition_module" => {
                        vec![int(blob), int(0), int(topology), text("crate")]
                    }
                    "rust_point_macro_item_module" => {
                        vec![
                            int(blob),
                            int(0),
                            int(topology),
                            text("crate"),
                            text("inner"),
                        ]
                    }
                    "rust_point_macro_item_hosts" => vec![text("src/lib.rs")],
                    "rust_point_named_macro_module" => {
                        vec![int(topology), text("crate"), text("inner")]
                    }
                    "rust_point_macro_item_name" => vec![int(blob), int(0)],
                    "rust_point_macro_items_present" => Vec::new(),
                    "rust_point_nominal_type_target" | "rust_point_block_local_type_target" => {
                        vec![int(0), int(0)]
                    }
                    "rust_point_block_local_type_gap_for_target" => vec![
                        int(0),
                        int(0),
                        int(0),
                        int(brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringGapOrigin::Extracted(
                                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder,
                            ),
                        )),
                    ],
                    "rust_point_trait_visible_at" | "rust_point_trait_impls_visible_at" => vec![
                        int(target_blob),
                        int(target_site),
                        int(topology),
                        text("crate"),
                        text("src/inner.rs"),
                        int(0),
                        int(0),
                        rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                    ],
                    "rust_point_block_local_trait_scope" => vec![int(0), int(0), int(0), int(0)],
                    "rust_point_other_block_local_trait_method" => vec![int(0), int(0), int(0)],
                    "rust_point_implemented_traits_declaring" => vec![
                        int(target_blob),
                        int(target_site),
                        text("method"),
                        Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                        text("src/inner.rs"),
                    ],
                    "rust_point_undecided_import_in_scope" => vec![int(0), int(0)],
                    "rust_point_trait_impl_member_at" => vec![
                        int(0),
                        int(0),
                        int(target_blob),
                        int(target_site),
                        text("src/inner.rs"),
                        int(target_blob),
                        int(target_site),
                        text("src/inner.rs"),
                        rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                    ],
                    "rust_point_store_trait_impl_rows"
                    | "rust_point_store_trait_impl_spellings"
                    | "rust_point_store_traits_implemented_by"
                    | "rust_point_store_types_implementing"
                    | "rust_point_store_traits_of_impl" => {
                        vec![
                            text(&blob_oid),
                            int(0),
                            text("src/lib.rs"),
                            rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                            Value::Blob(Vec::new()),
                        ]
                    }
                    "rust_point_reference_module_placements"
                    | "rust_point_owner_declaration" => vec![int(0), int(0)],
                    "rust_point_impl_item_traits" => vec![
                        int(0),
                        int(0),
                        rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                    ],
                    "rust_point_external_type_identity" => {
                        let namespace = brokk_bifrost_store::analyzer::store::resolution_prepare::resolution_rows::namespace_code(brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type);
                        let token: i64 = conn.query_row(
                            "SELECT json_extract(binding.end_fixed_key,'$[#-2][0]') FROM resolution_paths binding JOIN resolution_identities identity ON identity.id=binding.root_terminal WHERE binding.blob_id=?1 AND binding.start_node<>-1 AND binding.end_node=-1 AND binding.end_open_tail=1 AND identity.namespace=?2 LIMIT 1",
                            rusqlite::params![blob, namespace], |row| row.get(0)).unwrap();
                        vec![int(0), int(token), int(namespace)]
                    }
                    "rust_point_reference_names_macro_module" => vec![int(0), int(0), text("inner")],
                    "rust_point_reference_unit_adds_macro_scope" => vec![int(0), int(0)],
                    "rust_point_reference_file_adds_edge" => vec![int(0)],
                    "rust_point_reference_names_workspace_crate" => {
                        vec![
                            int(0),
                            int(0),
                            text("inner"),
                            rusqlite::types::Value::Blob(rust_unit_summary_derivation_identity().to_vec()),
                        ]
                    }
                    name if name.starts_with("rust_point_targets_") => {
                        let mut params = pin.params.clone();
                        params[0] = int(topology);
                        params[4] = int(topology);
                        params
                    }
                    name => panic!("populate the new point query's parameters: {name}"),
                };
                let mut parameter_sets = vec![pin.params.clone()];
                if pin.name == "rust_point_named" {
                    let mut selected = pin.params.clone();
                    selected[4] = text("Renamed");
                    selected[6] = int(edited_blob);
                    parameter_sets.push(selected);
                }
                for parameters in parameter_sets {
                    pin.params = parameters;
                    if pin.name == "rust_point_named" {
                        let names = conn
                            .prepare_cached(&pin.sql)
                            .unwrap()
                            .query_map(rusqlite::params_from_iter(pin.params.iter()), |row| {
                                row.get::<_, String>(2)
                            })
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let expected = if pin.params[6] == int(blob) {
                            "Thing"
                        } else {
                            "Other"
                        };
                        assert_eq!(names, [expected], "{state:?} {:?}", pin.params);
                    }
                    let plan = explain_pin(&conn, &pin);
                    if pin.name.starts_with("rust_published_")
                        || pin.name == "rust_certified_macro_module_prefix"
                    {
                        assert!(
                            plan.iter().all(|step| !step.contains("AUTOMATIC")),
                            "{state:?}: {} must use declared indexes: {plan:?}",
                            pin.name
                        );
                    }
                    eprintln!("{state:?} {}: {plan:?}", pin.name);
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_implemented_traits_declaring"
                            | "rust_point_undecided_import_in_scope"
                    ) {
                        // The recursive set of trait names is read whole, and
                        // its answers are made distinct.
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("AUTOMATIC")
                                    && (!step.starts_with("SCAN ") || step == "SCAN names")
                                    && (!step.contains("TEMP B-TREE")
                                        || pin.name == "rust_point_implemented_traits_declaring")
                            }),
                            "{state:?}: {} must seek every stored table: {plan:?}",
                            pin.name
                        );
                    }
                    if pin.name == "rust_point_external_binding" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH route USING PRIMARY KEY (summary_id=? AND module_path=? AND bound_name=?)")
                            }),
                            "{state:?}: {} must seek named Rust re-export routes: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("rust_resolution_unit_summary_import_routes_binder")
                            }),
                            "{state:?}: {} must seek Rust import binders by member/scope/name: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter().all(|step| !step.contains("AUTOMATIC")),
                            "{state:?}: {} must not build automatic route indexes: {plan:?}",
                            pin.name
                        );
                    }
                    if pin.name == "rust_point_summary_importing_files" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains(
                                    "rust_resolution_unit_summary_import_routes_target_identity",
                                )
                            }),
                            "{state:?} reverse named imports must use the target identity index: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| !step.contains("AUTOMATIC")),
                            "{state:?} reverse importer lookup must not build automatic indexes: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| !step.contains("SCAN versions")),
                            "{state:?} reverse importer lookup must seek the live target summary instead of scanning versions: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_imported_macro_definition" {
                        let count = |seek: &str| plan.iter().filter(|s| s.contains(seek)).count();
                        assert_eq!(
                            count("SEARCH target USING PRIMARY KEY (blob_id=? AND ordinal=?)"),
                            4,
                            "{state:?} glob arms must seek scoped ordinals: {plan:?}"
                        );
                        assert_eq!(
                            count("SEARCH target USING PRIMARY KEY (blob_id=?)"),
                            1,
                            "{state:?} only eligibility should walk all imports: {plan:?}"
                        );
                        assert_eq!(
                            count("USE TEMP B-TREE FOR ORDER BY"),
                            3,
                            "{state:?} two named-gap arms and one combined answer sort: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_path (rel_path=?)")
                            }),
                            "{state:?} imported macro lookup must seek selected members by path: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("rust_resolution_unit_summary_import_routes_site")
                            }),
                            "{state:?} imported macro lookup must seek named route sites: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH export USING COVERING INDEX rust_summary_decl_export_surface_endpoint (summary_id=? AND module_path=? AND namespace=? AND name=?)")
                            }),
                            "{state:?} imported macro lookup must seek target exports by unit/module/name: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH route USING PRIMARY KEY (summary_id=? AND member_ordinal=? AND source_import_id=? AND route_ordinal=?)")
                            }),
                            "{state:?} imported macro glob lookup must seek its Rust summary route: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_imports")
                                    && !step.contains("rust_crate_glob_imports")
                                    && !step.contains("rust_crate_exports")
                                    && !step.contains("rust_crate_container_sources")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?} imported macro lookup must use only live summary rows: {plan:?}"
                        );
                    }
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_access_placements"
                            | "rust_point_access_reference_placements"
                            | "rust_point_module_placements"
                    ) {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_blob (blob_id=?")
                            }) || (plan.iter().any(|step| {
                                step.contains("selected_rust_transient_placement_attributes_declaration (module_declaration=?")
                            }) && plan.iter().any(|step| {
                                step.contains("selected_resolution_transient_placements_member (summary_id=? AND member_ordinal=? AND container_path=? AND mount_ordinal=? AND scope_ordinal=?")
                            })) || (plan.iter().any(|step| {
                                step.contains("idx_workspace_file_versions_snapshot_blob (workspace_id=? AND lang=? AND generation=? AND blob_oid=?")
                            }) && plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_path (rel_path=?")
                            }) && plan.iter().any(|step| {
                                step.contains("selected_resolution_transient_placements_member (summary_id=? AND member_ordinal=?")
                            })),
                            "{state:?} placement lookup must seek by blob, declaration/full transient key, or snapshot blob/path/member: {plan:?}"
                        );
                    }
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_access_placements"
                            | "rust_point_access_reference_placements"
                            | "rust_point_module_placements"
                    ) {
                        assert!(
                            !plan.iter().any(|step| [
                                "SCAN members",
                                "SCAN member",
                                "SCAN placement",
                                "SCAN p "
                            ]
                            .iter()
                            .any(|prefix| step.starts_with(prefix))),
                            "{state:?} placement lookup must not scan members or placements: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_boundary_import_names" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_placements_member (summary_id=? AND member_ordinal=?")
                                    || step.contains("resolution_unit_summary_placements_surface_lookup (summary_id=? AND member_ordinal=?")
                            }),
                            "{state:?} boundary import names must seek member placements: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH gap USING INDEX sqlite_autoindex_rust_resolution_unit_summary_gaps_1 (summary_id=? AND gap_kind=? AND subject=?)")
                            }),
                            "{state:?} boundary import names must seek a summary gap by exact subject: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_gaps")
                                    && !step.contains("rust_crate_container_sources")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?} boundary import names must use selected summary rows: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_demand_reverse_export_names" {
                        for index in [
                            "rust_resolution_unit_summary_reexport_routes_target_identity",
                            "rust_resolution_unit_summary_glob_reexport_routes_target_identity",
                            "rust_resolution_unit_summary_import_routes_target_identity",
                        ] {
                            assert!(
                                plan.iter().any(|step| step.contains(index)),
                                "{state:?}: reverse demand closure must seek {index}: {plan:?}"
                            );
                        }
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_reexport_routes")
                                    && !step.contains("rust_crate_glob_reexport_routes")
                                    && !step.contains("rust_crate_imports")
                            }),
                            "{state:?}: reverse demand closure must use summary route rows: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_demand_prefix_modules" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_dependencies")
                            }),
                            "{state:?}: prefix reachability must traverse shared summary dependencies: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains(
                                    "SEARCH modules USING PRIMARY KEY (summary_id=? AND container_path=?) LEFT-JOIN",
                                )
                            }),
                            "{state:?}: prefix module lookup must seek Rust summary containers: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_dependencies")
                                    && !step.contains("rust_crate_containers")
                            }),
                            "{state:?}: prefix module lookup must use live summary rows: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_active_placed_modules" {
                        let members = plan.iter().position(|step| step.contains(
                            "SEARCH member USING COVERING INDEX resolution_unit_summary_members_path (rel_path=?)"
                        )).expect("placement proof seeks the candidate path before selected units");
                        let selected = plan.iter().position(|step| step.contains(
                            "SEARCH selected USING COVERING INDEX selected_rust_unit_summaries_summary (summary_id=?)"
                        )).expect("placement proof intersects selected units by summary id");
                        assert!(
                            members < selected,
                            "{state:?}: member seek must drive selection: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| !step.contains("SCAN selected")),
                            "{state:?}: placement proof cannot scan selected units: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_unresolved_trait_impl_files" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains(
                                    "rust_resolution_unit_summary_trait_endpoints_surface_unresolved",
                                )
                            }),
                            "{state:?}: unresolved trait candidates must seek by role and spelling: {plan:?}"
                        );
                        for index in [
                            "selected_rust_unit_summaries_summary",
                            "resolution_rust_structural_trait_impls_spelling",
                            "idx_workspace_file_versions_snapshot_kind",
                            "idx_workspace_file_versions_blob_root",
                            "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                            "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                        ] {
                            assert!(
                                plan.iter().any(|step| step.starts_with("SEARCH ") && step.contains(index)),
                                "{state:?}: trait impl candidates must seek {index}: {plan:?}"
                            );
                        }
                        assert!(
                            plan.iter().all(|step| {
                                !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: unresolved trait candidates use published summary rows without automatic indexes: {plan:?}"
                        );
                    }
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_trait_visible_at" | "rust_point_trait_impls_visible_at"
                    ) {
                        for index in [
                            "rust_resolution_unit_summary_exports_surface_declaration",
                            "rust_resolution_unit_summary_exports_surface_alias_target",
                            "rust_resolution_unit_summary_import_routes_target_identity",
                            "rust_resolution_unit_summary_glob_imports_target_identity",
                        ] {
                            assert!(
                                plan.iter().any(|step| step.contains(index)),
                                "{state:?}: {} must seek {index}: {plan:?}",
                                pin.name
                            );
                        }
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_trait_impls")
                                    && !step.contains("rust_crate_exports")
                                    && !step.contains("rust_crate_imports")
                                    && !step.contains("rust_crate_glob_imports")
                                    && !step.contains("rust_crate_versions")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: {} must use only live summary rows: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH rust_versions USING PRIMARY KEY")
                            }),
                            "{state:?}: {} must seek topology ids from the Rust summary crosswalk: {plan:?}",
                            pin.name
                        );
                    }
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_trait_impl_member_at" | "rust_point_impl_item_traits"
                    ) {
                        let endpoint_index = if pin.name == "rust_point_trait_impl_member_at" {
                            "rust_resolution_unit_summary_trait_endpoints_surface_target"
                        } else {
                            "rust_resolution_unit_summary_trait_endpoints_surface_impl"
                        };
                        assert!(
                            plan.iter().any(|step| step.contains(endpoint_index)),
                            "{state:?}: {} must seek endpoints through {endpoint_index}: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_trait_impls")
                                    && !step.contains("rust_crate_versions")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: {} must use live summary endpoints: {plan:?}",
                            pin.name
                        );
                    }
                    if pin.name.starts_with("rust_point_store_trait_")
                        || pin.name.starts_with("rust_point_store_types_implementing")
                    {
                        let endpoint_index = if pin.name == "rust_point_store_traits_of_impl" {
                            "rust_resolution_unit_summary_trait_endpoints_surface_impl"
                        } else {
                            "rust_resolution_unit_summary_trait_endpoints_surface_target"
                        };
                        assert!(
                            plan.iter().any(|step| step.contains(endpoint_index)),
                            "{state:?}: {} must seek through {endpoint_index}: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_trait_impls")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: {} must use live Rust summary endpoints without automatic indexes: {plan:?}",
                            pin.name
                        );
                    }
                    if pin.name == "rust_point_selected_macro_item_unit" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains(
                                    "rust_resolution_unit_summary_generated_names_declaration",
                                )
                            }),
                            "{state:?}: selected macro items must seek by declaration: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_blob (blob_id=?")
                                    || step.contains(
                                        "resolution_unit_summary_members_path (rel_path=?",
                                    )
                            }),
                            "{state:?}: selected macro items must seek their live member by blob or path: {plan:?}"
                        );
                        assert!(
                            plan.iter()
                                .all(|step| !step.contains("rust_crate_macro_items")),
                            "{state:?}: selected macro items must use Rust summary names: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_demand_modules" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_blob (blob_id=?")
                                    || step.contains(
                                        "resolution_unit_summary_members_path (rel_path=?",
                                    )
                            }),
                            "{state:?}: module enumeration must seek selected summary members by blob or path: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_placements_member (summary_id=? AND member_ordinal=?")
                                    || step.contains("resolution_unit_summary_placements_surface_lookup (summary_id=? AND member_ordinal=?")
                            }),
                            "{state:?}: module enumeration must seek placements by member: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_container_sources")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: module enumeration must use live summary placements: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_owner_declaration" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("resolution_unit_summary_members_blob (blob_id=?")
                                    || step.contains(
                                        "resolution_unit_summary_members_path (rel_path=?",
                                    )
                            }),
                            "{state:?}: declaration membership must seek selected summary members by blob: {plan:?}"
                        );
                        assert!(
                            plan.iter()
                                .all(|step| !step.contains("rust_crate_container_sources")),
                            "{state:?}: declaration membership must use live summary rows: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_dependency_boundary"
                        || pin.name == "rust_point_dependency"
                    {
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_dependencies")
                                    && !step.contains("rust_crate_topologies")
                            }),
                            "{state:?}: dependency names and boundaries must use live summary rows: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains(
                                    "SEARCH resolution_unit_summary_dependency_names USING",
                                ) && (step.contains(
                                    "resolution_unit_summary_dependency_names_owner_name",
                                ) || step
                                    .contains("resolution_unit_summary_dependency_names_name"))
                                    && step.contains("summary_id=?")
                                    && step.contains("name=?")
                            }),
                            "{state:?}: dependency lookup must seek the Rust extern-name crosswalk: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_topology_prelude" {
                        assert!(
                            plan.iter()
                                .all(|step| !step.contains("rust_crate_topologies")),
                            "{state:?}: edition and prelude must come from selected Rust summary contexts: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_topology_extern_prelude_open" {
                        assert!(
                            plan.iter()
                                .any(|step| step.contains("selected_rust_unit_summaries_summary"))
                                && plan.iter().any(|step| {
                                    step.contains(
                                        "SEARCH contexts USING INTEGER PRIMARY KEY (rowid=?)",
                                    )
                                })
                                && plan.iter().all(|step| {
                                    !step.contains("rust_crate_topologies")
                                        && !step.contains("AUTOMATIC")
                                }),
                            "{state:?}: the extern-prelude premise must seek selected summary and summary context without topology scans: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_reference_names_workspace_crate" {
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_dependencies")
                                    && !step.contains("rust_crate_imports")
                                    && !step.contains("rust_crate_container_sources")
                                    && !step.contains("rust_crate_topologies")
                                    && !step.contains("rust_crate_versions")
                                    && !step.contains("SCAN versions")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: workspace crate names must use live summary dependencies and routes: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("selected_rust_unit_summaries_summary")
                            }),
                            "{state:?}: requester crate selection must seek the live summary topology crosswalk: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("rust_resolution_unit_summary_import_routes_binder")
                            }),
                            "{state:?}: workspace crate aliases must seek summary import routes: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_reference_names_macro_module" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("rust_resolution_unit_summary_generated_names_module")
                            }),
                            "{state:?}: macro module names must seek the selected summary's generated-name rows: {plan:?}"
                        );
                        assert!(
                            plan.iter()
                                .all(|step| !step.contains("rust_crate_macro_items")),
                            "{state:?}: macro module names must use live Rust summary rows: {plan:?}"
                        );
                    }
                    if pin.name == "rust_published_export" {
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("SEARCH exports USING PRIMARY KEY (summary_id=? AND module_path=? AND namespace=? AND name=?)")
                                    || step.contains("SEARCH exports USING INDEX rust_resolution_unit_summary_exports_surface_point (summary_id=? AND module_path=? AND namespace=? AND name=?)")
                            }),
                            "{state:?}: exports must seek a selected unit/module/name: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| {
                                step.contains("rust_resolution_unit_summary_generated_names_name")
                            }),
                            "{state:?}: generated names must use their name index: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_overlay_import_targets" {
                        assert!(
                            plan.iter().any(|step| step
                                .contains("resolution_unit_summary_members_blob (blob_id=?")
                                || step
                                    .contains("resolution_unit_summary_members_path (rel_path=?")),
                            "{state:?}: overlay import source must seek shared membership by blob: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| { step.contains(
                                "SEARCH route USING COVERING INDEX rust_resolution_unit_summary_import_routes_site (summary_id=? AND member_ordinal=? AND import_id=? AND route_ordinal=?)"
                            ) || step.contains("SEARCH route USING PRIMARY KEY (summary_id=? AND member_ordinal=? AND import_id=? AND route_ordinal=?)") }),
                            "{state:?}: overlay import routes must seek by summary/member/import/route: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| !step.contains("AUTOMATIC")),
                            "{state:?}: overlay import route lookup must not build an automatic index: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_parent" {
                        assert!(
                            plan.iter().any(|step| step.contains(
                                "SEARCH placement USING PRIMARY KEY (summary_id=? AND container_path=?)"
                            )),
                            "{state:?}: parent module placement must use its summary/path key: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_container_declaration" {
                        assert!(
                            plan.iter().any(|step| step.contains(
                                "SEARCH child USING PRIMARY KEY (summary_id=? AND container_path=?)"
                            )) && plan.iter().any(|step| step.contains(
                                "SEARCH parent USING PRIMARY KEY (summary_id=? AND container_path=?)"
                            )),
                            "{state:?}: module declaration placements must use their summary/path keys: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_dependency" {
                        assert!(
                            plan.iter()
                                .any(|step| step.contains("selected_rust_unit_summaries_summary")),
                            "{state:?}: owner must seek the exact selected summary: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| step
                                .contains("resolution_unit_summary_dependency_names_owner_name")
                                || step.contains("resolution_unit_summary_dependency_names_name")),
                            "{state:?}: dependency extern names must use their summary index: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| {
                                !step.contains("rust_crate_versions")
                                    && !step.contains("SCAN versions")
                                    && !step.contains("SCAN shared_version")
                                    && !step.contains("AUTOMATIC")
                            }),
                            "{state:?}: dependency targets must come from selected live summaries without scans or automatic indexes: {plan:?}"
                        );
                        // The unavailable-key arm seeks each owner/key pair on the
                        // composite key; a scan of the owner's dependency rows or a
                        // per-lookup automatic index would make it linear in them.
                        assert!(
                            plan.iter()
                                .any(|step| step.contains("SEARCH dependency USING")
                                    && step.contains("(summary_id=? AND dependency_unit_key=?)"))
                                && plan.iter().all(|step| !step.contains("SCAN dependency")),
                            "{state:?}: unavailable dependency keys must seek the owner/key index: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_macro_import_target_range" {
                        assert!(
                            plan.iter().any(|step| step.contains(
                                "SEARCH source_occurrence_arenas USING INTEGER PRIMARY KEY (rowid=?)"
                            )),
                            "{state:?}: {plan:?}"
                        );
                        assert!(
                            !plan
                                .iter()
                                .any(|step| step.contains("SCAN") || step.contains("json_each")),
                            "{state:?}: {plan:?}"
                        );
                    }
                    assert!(
                        !plan.iter().any(|step| step.contains("SCAN exports")),
                        "{state:?} {} scans exports: {plan:?}",
                        pin.name
                    );
                    // The derive-helper macro-input arm probes the statement's small
                    // mount_ctx CTE by mount ordinal through one transient index
                    // (#16147); no stored table gets an automatic index.
                    assert!(
                        !plan.iter().any(|step| step.contains("AUTOMATIC")
                            && !(pin.name == "rust_point_derive_helper_conditions"
                                && step == "SEARCH x USING AUTOMATIC COVERING INDEX (mount_ordinal=?)")),
                        "{state:?} {} uses an automatic index: {plan:?}",
                        pin.name
                    );
                    assert!(
                        plan.iter().any(|step| step.contains("SEARCH")),
                        "{state:?} {} has no indexed lookup: {plan:?}",
                        pin.name
                    );
                    if pin.name == "rust_graph_crate_member_files" {
                        assert!(
                            plan.iter()
                                .any(|step| step.contains("selected_rust_unit_summaries_key")),
                            "{state:?} {} must seek the active unit version: {plan:?}",
                            pin.name
                        );
                        assert!(
                            plan.iter()
                                .any(|step| step.contains("resolution_unit_summary_members")),
                            "{state:?} {} must seek shared summary members: {plan:?}",
                            pin.name
                        );
                    }
                    if pin.name == "rust_point_file_crates" {
                        assert!(
                            plan.iter().any(|step| step
                                .contains("resolution_unit_summary_members_blob (blob_id=?")
                                || step
                                    .contains("resolution_unit_summary_members_path (rel_path=?")),
                            "{state:?} {} must seek members by blob or path: {plan:?}",
                            pin.name
                        );
                    }
                    // The derive-helper read seeks a mount and its exact
                    // reason or partial frontier. Its only table walks are
                    // JSON arrays and the selection-local summary roster.
                    if pin.name == "rust_point_derive_helper_conditions" {
                        assert!(
                            plan.iter().any(|step| step
                                .contains("source_rust_macro_inputs_conditional_frontier")),
                            "{state:?} conditional frontiers must use their partial index: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| step
                                .contains("source_rust_declaration_properties_derive_helpers")),
                            "{state:?} derive-helper read skips its partial index: {plan:?}"
                        );
                        assert!(
                            plan.iter().any(|step| step
                                .contains("source_rust_declaration_properties_builtin_derives")),
                            "{state:?} built-in derive read skips its partial index: {plan:?}"
                        );
                        assert!(
                            plan.iter().all(|step| !step.starts_with("SCAN ")
                                || step.contains("reached")
                                || step.contains("helper")
                                || step.contains("derive")
                                || matches!(
                                    step.split_ascii_whitespace().nth(1),
                                    Some(
                                        "selected" | "candidate" | "cfg_candidates" | "cfg_mounts"
                                    )
                                )),
                            "{state:?} derive-helper read scans a table: {plan:?}"
                        );
                    }
                    if pin.name == "rust_point_named" {
                        assert!(
                            !plan.iter().any(|step| step.contains("SCAN imports")),
                            "{state:?} {:?} scans import inventory: {plan:?}",
                            pin.params
                        );
                    }
                    // The implemented-trait read keys every table by the one
                    // mount and semantic it asks about. The only scans allowed
                    // are the placement view's own scope-alignment recursion.
                    if matches!(
                        pin.name.as_str(),
                        "rust_point_reference_module_placements"
                            | "rust_point_owner_declaration"
                            | "rust_point_impl_item_traits"
                            | "rust_point_trait_impl_member_at"
                            | "rust_point_external_type_identity"
                    ) {
                        assert!(
                            !plan.iter().any(|step| step.starts_with("SCAN ")
                                && step != "SCAN CONSTANT ROW"
                                && step != "SCAN aligned"),
                            "{state:?} {} scans a table: {plan:?}",
                            pin.name
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[hardwon("#16383: imported macro point lookup must seek populated source and binding rows")]
    fn rust_imported_macro_definition_has_populated_plan_before_and_after_analyze() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;

        let mut source = String::from(
            "mod a { macro_rules! foo { () => { 1 } } pub(crate) use foo; }\nuse a::foo;\nmod selected { pub fn probe() -> i32 { use super::*; foo!() } }\n",
        );
        for ordinal in 0..64 {
            source.push_str(&format!("mod m{ordinal};\n"));
        }
        let mut project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='macro_pin'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source);
        for ordinal in 0..64 {
            project = project.file(
                format!("src/m{ordinal}.rs"),
                format!(
                    "use super::*; pub fn probe() -> i32 {{ foo!() }} const N: usize = {ordinal};\n"
                ),
            );
        }
        let project = project.build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let blob: i64 = conn.query_row(
            "SELECT blob.id FROM selected_workspace_file_versions files JOIN blobs blob ON blob.lang=files.lang AND blob.blob_oid=files.blob_oid AND blob.parse_variant=files.parse_variant WHERE files.lang='rust' AND files.rel_path='src/lib.rs'",
            [], |row| row.get(0)).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')", [blob]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let position: i64 = conn.query_row(
            "SELECT min(start_byte) FROM source_rust_macro_invocations WHERE blob_id=?1 AND macro_name='foo'",
            [blob], |row| row.get(0)).unwrap();
        for (table, minimum) in [
            ("blobs", 64),
            ("source_rust_item_contexts", 64),
            ("source_rust_item_macro_expansions", 64),
            ("source_rust_item_import_contexts", 64),
            ("rust_resolution_unit_summary_glob_imports", 64),
            ("rust_resolution_unit_summary_binding_alternatives", 64),
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert!(
                count >= minimum,
                "{table} needs populated statistics: {count}"
            );
        }
        let mut pin = pinned("rust_point_imported_macro_definition");
        pin.params = vec![
            Value::Text("src/lib.rs".into()),
            Value::Integer(position),
            Value::Text("foo".into()),
        ];
        let rows = conn
            .prepare(&pin.sql)
            .unwrap()
            .query_map(rusqlite::params_from_iter(pin.params.iter()), |row| {
                row.get::<_, Option<i64>>(1)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            rows.iter().any(Option::is_some),
            "the production-shaped lookup must find the selected macro: {rows:?}"
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for phase in ["before ANALYZE", "after ANALYZE"] {
                if phase == "after ANALYZE" {
                    conn.execute_batch("ANALYZE").unwrap();
                }
                let plan = explain_pin(&conn, &pin);
                eprintln!("{state:?} {phase}: {plan:?}");
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")),
                    "{state:?} {phase}: {plan:?}"
                );
                for required in [
                    "rust_resolution_unit_summary_import_routes_site",
                    "rust_resolution_unit_summary_effective_bindings_member_name",
                    "rust_summary_alternatives_owner",
                    "SEARCH import_context USING PRIMARY KEY",
                    "occurrence_id=?",
                ] {
                    assert!(
                        plan.iter().any(|step| step.contains(required)),
                        "{state:?} {phase} missing {required}: {plan:?}"
                    );
                }
                // Migration 0596 adds a span index: populated ANALYZE selects
                // the tighter blob-and-start seek; a statistics-free store
                // retains the primary-key blob seek.
                let invocation_seek = if phase == "before ANALYZE" {
                    "SEARCH invocation USING PRIMARY KEY (blob_id=?)"
                } else {
                    "SEARCH invocation USING INDEX source_rust_macro_invocations_by_span (blob_id=? AND start_byte=?)"
                };
                assert!(
                    plan.iter().any(|step| step.contains(invocation_seek)),
                    "{state:?} {phase} missing {invocation_seek}: {plan:?}"
                );
                for forbidden in [
                    "SCAN blob",
                    "SCAN blobs",
                    "SCAN target",
                    "SCAN import_context",
                    "SCAN first",
                    "SCAN other",
                ] {
                    assert!(
                        plan.iter().all(|step| {
                            step.as_str() != forbidden
                                && !step.starts_with(&format!("{forbidden} "))
                        }),
                        "{state:?} {phase} has {forbidden}: {plan:?}"
                    );
                }
            }
        }

        // The mutations below deliberately damage only this disposable store.
        // Fixture scope grants test-only writes through the sealed-family guard.
        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);

        // A local glob needs its own complete certificate, even when its
        // owner is closed. Remove or open just that certificate and verify
        // that the point lookup emits an incomplete result, not no definition.
        let (summary, local_owner): (i64, i64) = conn.query_row(
            "SELECT owner.summary_id,owner.owner_handle FROM rust_resolution_unit_summary_binding_owners owner JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle) JOIN resolution_unit_summary_members member ON member.summary_id=owner.summary_id AND member.member_ordinal=owner.member_ordinal WHERE owner.kind='local' AND member.blob_id=?1 AND name.namespace='macro' AND name.name='foo'",
            [blob], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        for statement in [
            "UPDATE rust_resolution_unit_summary_binding_names SET complete=0 WHERE summary_id=?1 AND owner_handle=?2 AND namespace='macro' AND name='foo'",
            "DELETE FROM rust_resolution_unit_summary_binding_names WHERE summary_id=?1 AND owner_handle=?2 AND namespace='macro' AND name='foo'",
        ] {
            conn.execute_batch("SAVEPOINT damaged_certificate").unwrap();
            assert_eq!(
                conn.execute(statement, rusqlite::params![summary, local_owner])
                    .unwrap(),
                1
            );
            let rows = conn
                .prepare(&pin.sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(pin.params.iter()), |row| {
                    row.get::<_, Option<i64>>(1)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                rows.iter().any(Option::is_none),
                "damaged local certificate must be incomplete: {rows:?}"
            );
            conn.execute_batch("ROLLBACK TO damaged_certificate; RELEASE damaged_certificate")
                .unwrap();
        }

        // Corrupt only this disposable fixture, rolling each change back, to
        // prove that incomplete or ambiguous scope cannot select an endpoint.
        let import_occurrence: i64 = conn.query_row(
            "SELECT declaration_occurrence_id FROM source_rust_import_targets WHERE blob_id=?1 AND is_glob=1 ORDER BY ordinal LIMIT 1",
            [blob], |row| row.get(0)).unwrap();
        for table in [
            "source_rust_import_contexts",
            "source_rust_item_import_contexts",
        ] {
            conn.execute_batch("SAVEPOINT missing_scope").unwrap();
            conn.execute(
                &format!("DELETE FROM {table} WHERE blob_id=?1 AND declaration_occurrence_id=?2"),
                rusqlite::params![blob, import_occurrence],
            )
            .unwrap();
            let first: Option<i64> = conn
                .query_row(
                    &pin.sql,
                    rusqlite::params_from_iter(pin.params.iter()),
                    |row| row.get(1),
                )
                .unwrap();
            assert!(first.is_none(), "missing {table} must refuse the binding");
            conn.execute_batch("ROLLBACK TO missing_scope; RELEASE missing_scope")
                .unwrap();
        }
        conn.execute_batch("SAVEPOINT ambiguous_scope").unwrap();
        conn.execute(
            "INSERT INTO source_rust_macro_invocations(provenance,blob_id,occurrence_id,macro_name,start_byte,end_byte) SELECT provenance,blob_id,occurrence_id+100000,macro_name,start_byte,end_byte FROM source_rust_macro_invocations WHERE blob_id=?1 AND start_byte=?2",
            rusqlite::params![blob, position],
        ).unwrap();
        let first: Option<i64> = conn
            .query_row(
                &pin.sql,
                rusqlite::params_from_iter(pin.params.iter()),
                |row| row.get(1),
            )
            .unwrap();
        assert!(
            first.is_none(),
            "ambiguous invocation context must refuse the binding"
        );
        conn.execute_batch("ROLLBACK TO ambiguous_scope; RELEASE ambiguous_scope")
            .unwrap();
    }

    #[test]
    fn imported_macro_scoped_seeks_preserve_ordered_answers() {
        use brokk_bifrost_store::analyzer::store::{
            ensure_revisioned_workspace_views, fill_selected_rust_units,
            planner_statistics::pinned_plans::prepare_pin_context,
            resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL,
            rust_crates::register_point_export_functions, sealed_families::Fixture,
        };

        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='routes'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "mod shared;")
            .file("src/main.rs", "mod shared; fn main() {}")
            .file(
                "src/shared.rs",
                r#"
                mod a { macro_rules! foo { () => { 1 } } pub(crate) use foo; }
                mod b { macro_rules! foo { () => { 2 } } pub(crate) use foo; }
                use a::foo;
                fn named() { foo!(); }
                mod private { use super::*; fn probe() { foo!(); } }
                mod competing { use super::a::*; use super::b::*; fn probe() { foo!(); } }
                mod sibling { use super::b::*; fn probe() { foo!(); } }
                mod nested {
                    use super::a::*;
                    fn probe() {
                        foo!();
                        { use super::b::foo; foo!(); }
                        foo!();
                    }
                }
            "#,
            )
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        register_point_export_functions(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'",
        )
        .unwrap();
        fill_selected_rust_units(&conn).unwrap();
        let path = "src/shared.rs";
        let (blob, placements): (i64, i64) = conn
            .query_row(
                "SELECT blob_id,count(DISTINCT crate_key) FROM selected_rust_placement_sources
             WHERE rel_path=?1 GROUP BY blob_id",
                [path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(placements >= 2);
        conn.execute(
            "INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,
             semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust',?2)",
            rusqlite::params![blob, path],
        )
        .unwrap();
        conn.execute_batch(SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .unwrap();
        let starts = conn
            .prepare(
                "SELECT start_byte FROM source_rust_macro_invocations
             WHERE blob_id=?1 AND macro_name='foo' ORDER BY start_byte",
            )
            .unwrap()
            .query_map([blob], |r| r.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(starts.len(), 7);

        // Differential control: enumerate unfiltered targets and test membership by EXISTS,
        // retaining the original compound ORDER BY. Share the unchanged binding proofs.
        let sql = SELECT_IMPORTED_MACRO_DEFINITION;
        let control = sql
            .lines()
            .filter(|line| !line.contains("CROSS JOIN scoped_imports AS scoped"))
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "eligible AS source ON +source",
                "source_rust_import_targets AS source ON source",
            )
            .replace(
                "source.ordinal=+scoped.ordinal",
                "EXISTS(SELECT 1 FROM scoped_imports AS scoped
                      WHERE +scoped.blob_id=source.blob_id AND +scoped.ordinal=source.ordinal)",
            )
            .replace("), answers AS MATERIALIZED (", ")")
            .replace(")\nSELECT * FROM answers\nORDER BY", "ORDER BY");
        let compare = |position| {
            let run = |query: &str| {
                let mut stmt = conn.prepare(query).unwrap();
                let rows = stmt
                    .query_map(rusqlite::params![path, position, "foo"], |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<i64>>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                (rows, stmt.get_status(rusqlite::StatementStatus::Sort))
            };
            let (rows, sorts) = run(sql);
            let (expected, prior_sorts) = run(&control);
            assert_eq!(rows, expected, "position {position}");
            assert!(
                sorts <= 5 && sorts < prior_sorts,
                "{sorts} vs {prior_sorts}"
            );
            rows
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let rows = starts.iter().copied().map(compare).collect::<Vec<_>>();
            assert!(
                rows[0].iter().any(|r| r.1.is_some() && r.3 == 0),
                "{state}: {rows:?}"
            );
            assert!(
                rows[1].iter().any(|r| r.1.is_some() && r.3 == 1),
                "{state}: {rows:?}"
            );
            assert!(!rows[2].is_empty(), "{state}: {rows:?}");
            assert_ne!(rows[3], rows[4], "{state}: {rows:?}");
            assert_eq!(rows[4], rows[6], "{state}: {rows:?}");
            assert_ne!(rows[4], rows[5], "{state}: {rows:?}");
        }

        let _fixture = Fixture::new(&conn);
        // A local named import applies exactly at its start and ceases at its end.
        let local = starts[5];
        for (start, end) in [(local, local + 1), (local - 1, local)] {
            conn.execute_batch("SAVEPOINT endpoints").unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE source_rust_import_contexts
                     SET local_scope_start_byte=?2, local_scope_end_byte=?3
                     WHERE blob_id=?1 AND local_scope_start_byte<=?4 AND ?4<local_scope_end_byte",
                    rusqlite::params![blob, start, end, local],
                )
                .unwrap(),
                1
            );
            let rows = compare(local);
            assert_eq!(
                rows.iter().any(|row| row.2 == 1 && row.3 == 0),
                local == start,
                "{rows:?}"
            );
            conn.execute_batch("ROLLBACK TO endpoints; RELEASE endpoints")
                .unwrap();
        }

        // Lose both joined facts on a named import. The NULL/NULL row can block any rank.
        conn.execute_batch("SAVEPOINT missing").unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE rust_import_targets SET bound_name=NULL,
             source_import_id=999999,source_context_occurrence_id=999999
             WHERE blob_id=?1 AND ordinal=(SELECT min(ordinal) FROM source_rust_import_targets
              WHERE blob_id=?1 AND bound_name='foo' AND owner_module='')",
                [blob],
            )
            .unwrap(),
            1
        );
        assert_eq!(compare(starts[0]).first(), Some(&(None, None, 0, 0)));
        conn.execute_batch("ROLLBACK TO missing; RELEASE missing")
            .unwrap();
    }

    #[test]
    fn placement_terminal_node_seeks_digest_with_skewed_statistics() {
        use brokk_bifrost_store::analyzer::store::{AnalyzerStore, sealed_families::Fixture};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = Fixture::new(&conn);
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest)
             VALUES(1,7,zeroblob(32)),(2,8,zeroblob(32))",
        )
        .unwrap();
        let digest = "00".repeat(32);
        let batch =
            format!(r#"[[2,1,2,"{digest}"],[4,3,1,"01"],[2,1,1,"{digest}"],[2,1,2,"{digest}"]]"#);
        let mut pin = pinned("rust_point_placement_terminal_node");
        pin.params = vec![Value::Text(batch.clone())];
        let verify = |label: &str| {
            let plan = explain_pin(&conn, &pin);
            assert!(
                plan.iter().any(|s| s.contains("SEARCH node USING")
                    && s.contains("(blob_id=? AND identity_digest=?)")),
                "{label}: {plan:?}"
            );
            let keys = conn
                .prepare(&pin.sql)
                .unwrap()
                .query_map([&batch], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(keys, [(2, 1, 8), (2, 1, 7), (2, 1, 8)], "{label}");
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            verify(&state.to_string());
        }
        conn.execute_batch(
            "DELETE FROM sqlite_stat1 WHERE tbl='resolution_node_catalog';
             INSERT INTO sqlite_stat1 SELECT 'resolution_node_catalog',name,'633359 1001 1001'
             FROM pragma_index_list('resolution_node_catalog') WHERE origin='u';
             ANALYZE sqlite_schema",
        )
        .unwrap();
        verify("skewed");
    }

    #[test]
    #[hardwon("#16383: review: unknown cfg with missing import context must compete with a glob")]
    fn imported_macro_unknown_cfg_missing_scope_fails_closed() {
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;

        let project = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='macro_unknown'\nversion='0.1.0'\nedition='2021'\n")
            .file("src/lib.rs", "mod a { macro_rules! foo { () => { 1 } } pub(crate) use foo; }\nmod selected { use super::a::*; #[cfg(any())] use super::a::foo; pub fn probe() -> i32 { foo!() } }\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let blob: i64 = conn.query_row("SELECT blob.id FROM selected_workspace_file_versions files JOIN blobs blob ON blob.lang=files.lang AND blob.blob_oid=files.blob_oid AND blob.parse_variant=files.parse_variant WHERE files.lang='rust' AND files.rel_path='src/lib.rs'", [], |row| row.get(0)).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')", [blob]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let position: i64 = conn.query_row("SELECT start_byte FROM source_rust_macro_invocations WHERE blob_id=?1 AND macro_name='foo'", [blob], |row| row.get(0)).unwrap();
        let occurrence: i64 = conn.query_row("SELECT declaration_occurrence_id FROM source_rust_import_targets WHERE blob_id=?1 AND bound_name='foo' ORDER BY ordinal DESC LIMIT 1", [blob], |row| row.get(0)).unwrap();
        let pin = pinned("rust_point_imported_macro_definition");
        let lookup = || {
            conn.prepare(&pin.sql)
                .unwrap()
                .query_map(rusqlite::params!["src/lib.rs", position, "foo"], |row| {
                    row.get::<_, Option<i64>>(1)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(
            lookup().iter().any(Option::is_some),
            "glob must have an endpoint"
        );
        let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(&conn);
        assert_eq!(conn.execute("UPDATE source_rust_import_contexts SET cfg_condition='unknown' WHERE blob_id=?1 AND declaration_occurrence_id=?2", rusqlite::params![blob, occurrence]).unwrap(), 1);
        assert_eq!(conn.execute("DELETE FROM source_rust_item_import_contexts WHERE blob_id=?1 AND declaration_occurrence_id=?2", rusqlite::params![blob, occurrence]).unwrap(), 1);
        let cfg: i64 = conn.query_row("SELECT cr_cfg(cfg_condition, '[]') FROM source_rust_import_targets WHERE blob_id=?1 AND declaration_occurrence_id=?2", rusqlite::params![blob, occurrence], |row| row.get(0)).unwrap();
        assert_eq!(cfg, -1);
        let rows = lookup();
        assert!(
            rows.first().is_some_and(Option::is_none),
            "unknown named import must precede glob: {rows:?}"
        );
    }

    #[test]
    fn rust_unit_membership_and_graph_queries_have_indexed_plans() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='pin'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn item() {}\n")
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(
            &conn,
        );
        brokk_bifrost_store::analyzer::store::rust_crates::register_point_export_functions(&conn)
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let (key, blob): (Vec<u8>, i64) = conn.query_row(
            "SELECT crate_key,blob_id FROM selected_rust_placement_sources WHERE rel_path='src/lib.rs' LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        let summary_id: i64 = conn
            .query_row(
                "SELECT summary_id FROM selected_rust_unit_summaries WHERE unit_key=?1",
                [&key],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(0,?1,'rust','rust','src/lib.rs')", [blob]).unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
        let member_files = pinned("rust_graph_crate_member_files");
        let graph_keys = pinned("rust_graph_crate_keys");
        let file_crates = pinned("rust_point_file_crates");
        let mut cfg = pinned("rust_point_cfg");
        let mut modules = pinned("rust_point_modules");
        let mut module_placements = pinned("rust_point_module_placements");
        let graph_definitions = pinned("rust_graph_definitions");
        let mut member_files = member_files;
        member_files.params = vec![rusqlite::types::Value::Blob(key.clone())];
        let mut file_crates = file_crates;
        file_crates.params = vec![
            rusqlite::types::Value::Integer(blob),
            rusqlite::types::Value::Text("src/lib.rs".to_owned()),
        ];
        cfg.params = vec![rusqlite::types::Value::Blob(key.clone())];
        modules.params = vec![rusqlite::types::Value::Integer(summary_id)];
        module_placements.params = vec![
            rusqlite::types::Value::Integer(blob),
            rusqlite::types::Value::Text("crate".to_owned()),
        ];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for pin in [
                &graph_keys,
                &member_files,
                &file_crates,
                &cfg,
                &modules,
                &module_placements,
                &graph_definitions,
            ] {
                let plan = explain_pin(&conn, pin);
                eprintln!("{state:?} {}: {plan:?}", pin.name);
                assert!(
                    !plan.iter().any(|step| step.contains("AUTOMATIC")),
                    "{state:?} {} uses an automatic index: {plan:?}",
                    pin.name
                );
                assert!(
                    pin.name == "rust_graph_crate_keys"
                        || plan.iter().any(|step| step.contains("SEARCH")),
                    "{state:?} {} has no indexed seek: {plan:?}",
                    pin.name
                );
            }
            let member_plan = explain_pin(&conn, &member_files);
            let keys_plan = explain_pin(&conn, &graph_keys);
            assert!(
                keys_plan
                    .iter()
                    .any(|step| step.contains("SCAN selected_rust_unit_summaries USING COVERING INDEX selected_rust_unit_summaries_key")),
                "{state:?} crate key enumeration must walk the selected unit key index: {keys_plan:?}"
            );
            assert!(
                member_plan.iter().any(|step| {
                    step.contains("SEARCH units USING INDEX selected_rust_unit_summaries_key")
                        && step.contains("unit_key=?")
                }),
                "{state:?} member enumeration must seek the active unit version: {member_plan:?}"
            );
            assert!(
                member_plan.iter().any(|step| {
                    step.contains("SEARCH members USING PRIMARY KEY (summary_id=?)")
                }),
                "{state:?} member enumeration must seek shared members: {member_plan:?}"
            );
            let file_plan = explain_pin(&conn, &file_crates);
            assert!(
                file_plan
                    .iter()
                    .any(|step| step.contains("resolution_unit_summary_members_path")),
                "{state:?} file-to-crate lookup must seek members by path: {file_plan:?}"
            );
            let cfg_plan = explain_pin(&conn, &cfg);
            assert!(
                cfg_plan.iter().any(|step| {
                    step.contains("SEARCH units USING INDEX selected_rust_unit_summaries_key")
                        && step.contains("unit_key=?")
                }),
                "{state:?} Rust cfg lookup must seek the selected unit version: {cfg_plan:?}"
            );
            assert!(
                cfg_plan
                    .iter()
                    .any(|step| { step.contains("SEARCH contexts USING INTEGER PRIMARY KEY") }),
                "{state:?} Rust cfg lookup must seek the summary context: {cfg_plan:?}"
            );
            let graph_plan = explain_pin(&conn, &graph_definitions);
            assert!(
                graph_plan.iter().any(|step| step == "SCAN units"),
                "{state:?} graph definition enumeration must enumerate only materialized selected units: {graph_plan:?}"
            );
            assert!(
                graph_plan.iter().any(|step| {
                    step.contains("SEARCH members USING PRIMARY KEY (summary_id=?)")
                }),
                "{state:?} graph definition enumeration must seek summary members: {graph_plan:?}"
            );
            let modules_plan = explain_pin(&conn, &modules);
            assert!(
                modules_plan.iter().any(|step| {
                    step.contains("SEARCH root USING INDEX selected_rust_unit_summaries_summary")
                        && step.contains("summary_id=?")
                }),
                "{state:?} module enumeration must seek its live summary: {modules_plan:?}"
            );
            assert!(
                modules_plan.iter().any(|step| {
                    step.contains("SEARCH graph USING INDEX selected_rust_unit_closure_summary")
                }),
                "{state:?} module dependency closure must seek materialized root rows: {modules_plan:?}"
            );
            assert!(
                modules_plan
                    .iter()
                    .any(|step| step.contains("SEARCH p USING COVERING INDEX resolution_unit_summary_placements_surface_lookup (summary_id=?)")),
                "{state:?} module enumeration must seek Rust placements by the selected closure summary: {modules_plan:?}"
            );
            let module_placements_plan = explain_pin(&conn, &module_placements);
            assert!(
                module_placements_plan
                    .iter()
                    .any(|step| step.contains("resolution_unit_summary_members_path (rel_path=?)")),
                "{state:?} module placement lookup must seek members by path: {module_placements_plan:?}"
            );
        }
    }

    /// An override never ties with the method it overrides. Here the trait's
    /// own module holds an item macro the producer cannot expand, so the
    /// impl's trait path names `Op` through a lookup that is not proven
    /// exhaustive and the impl's trait frontier is incomplete. The frontier
    /// still names `Op`, so the trait-item replay skips `Op` and answers the
    /// override alone. Found by the point-answer census (2026-09-24): counting
    /// such an item as one of an unnameable trait made the replay find `Op`
    /// again and report a false E0034 tie. rustc calls the override.
    #[test]
    #[hardwon("2150d85feb2f: an impl override was counted twice as an E0034 tie")]
    fn an_override_does_not_tie_with_the_method_it_overrides() {
        let source = "unexpanded_item_macro!();\ntrait Op {\n    fn name(&self) -> u8 {\n        0\n    }\n}\nstruct Service;\nimpl Op for Service {\n    fn name(&self) -> u8 {\n        1\n    }\n}\n\nfn caller(service: Service) {\n    service.name();\n}\n";
        let outcome = qualified_member_outcome(&[("t.rs", source)], "t.rs", "service.name");
        let names = outcome
            .definitions
            .iter()
            .map(|unit| unit.short_name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["Service.name".to_owned()], "{outcome:?}");
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind != "unordered_candidates"),
            "{outcome:?}"
        );
    }

    /// A two-crate workspace in the shape the point-answer census found the
    /// cross-crate tie on: `core-crate` declares `CodeUnitIndex`, `analysis`
    /// implements it for `JavaAnalyzer` in `analyzer/java/mod.rs` and names it
    /// through `analyzer_mod`'s re-export, and `java_prelude` precedes the
    /// impl. `analysis` calls the method from the impl's file, from another
    /// file of its library, and from an integration test.
    fn cross_crate_override_files(analysis_mod: &str, java_prelude: &str) -> Vec<(String, String)> {
        [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"core\", \"analysis\"]\nresolver = \"2\"\n".to_owned(),
            ),
            (
                "core/Cargo.toml",
                "[package]\nname = \"core-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                    .to_owned(),
            ),
            ("core/src/lib.rs", "pub mod analyzer;\n".to_owned()),
            ("core/src/analyzer/mod.rs", "pub mod code_unit_index;\n".to_owned()),
            (
                "core/src/analyzer/code_unit_index.rs",
                "pub trait CodeUnitIndex {\n    fn get_definitions(&self) -> u8 {\n        0\n    }\n}\n"
                    .to_owned(),
            ),
            (
                "analysis/Cargo.toml",
                "[package]\nname = \"analysis\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-crate = { path = \"../core\" }\n"
                    .to_owned(),
            ),
            ("analysis/src/lib.rs", "pub mod analyzer;\nmod caller;\n".to_owned()),
            (
                "analysis/src/caller.rs",
                "use crate::analyzer::java::JavaAnalyzer;\nuse crate::analyzer::CodeUnitIndex;\n\nfn same_crate(same: JavaAnalyzer) {\n    same.get_definitions();\n}\n"
                    .to_owned(),
            ),
            ("analysis/src/analyzer/mod.rs", analysis_mod.to_owned()),
            ("analysis/src/analyzer/java/tests.rs", "fn t() {}\n".to_owned()),
            (
                "analysis/src/analyzer/java/mod.rs",
                format!(
                    "pub struct JavaAnalyzer;\n{java_prelude}\nimpl CodeUnitIndex for JavaAnalyzer {{\n    fn get_definitions(&self) -> u8 {{\n        1\n    }}\n}}\n\nfn same_file(analyzer: JavaAnalyzer) {{\n    analyzer.get_definitions();\n}}\n"
                ),
            ),
            (
                "analysis/tests/t.rs",
                "use analysis::analyzer::java::JavaAnalyzer;\nuse analysis::analyzer::CodeUnitIndex;\n\nfn integration(ext: JavaAnalyzer) {\n    ext.get_definitions();\n}\n"
                    .to_owned(),
            ),
        ]
        .into_iter()
        .map(|(name, contents)| (name.to_owned(), contents))
        .collect()
    }

    const MODULE_IMPORT_REEXPORT: &str = "pub mod java;\nuse core_crate::analyzer::{code_unit_index};\npub use code_unit_index::CodeUnitIndex;\n";

    /// The override answers alone, with no tie reason, from every caller.
    fn assert_override_alone(analysis_mod: &str, java_prelude: &str, callers: &[(&str, &str)]) {
        let files = cross_crate_override_files(analysis_mod, java_prelude);
        let files = files
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_str()))
            .collect::<Vec<_>>();
        for (caller, path) in callers {
            let outcome = qualified_member_outcome(&files, caller, path);
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.short_name().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                names,
                vec!["JavaAnalyzer.get_definitions".to_owned()],
                "{caller}: {outcome:?}"
            );
            assert!(
                outcome.diagnostics.iter().all(|diagnostic| {
                    diagnostic.kind != "unordered_candidates"
                        && !diagnostic.message.contains("inconsistent_precedence")
                }),
                "{caller}: {outcome:?}"
            );
        }
    }

    const ALL_CALLERS: [(&str, &str); 3] = [
        (
            "analysis/src/analyzer/java/mod.rs",
            "analyzer.get_definitions",
        ),
        ("analysis/src/caller.rs", "same.get_definitions"),
        ("analysis/tests/t.rs", "ext.get_definitions"),
    ];

    /// An impl item's trait is the one crate derivation bound in the impl's
    /// own crate. Asked from an integration test, the impl header's lexical
    /// lookup runs in the test's crate, whose request compiles no route for
    /// the library's `crate::`; the crate rows still name `CodeUnitIndex`, so
    /// the override answers alone from the impl's file, from its crate, and
    /// from the test. Found by the point-answer census (2026-09-24): 1,522
    /// Bifrost sites, all calls from another crate, tied the override with
    /// the declaration it overrides.
    #[test]
    #[hardwon("2cb71a73a409: a module re-export must not create a false override tie")]
    fn a_cross_crate_override_does_not_tie_through_a_module_import_reexport() {
        assert_override_alone(
            MODULE_IMPORT_REEXPORT,
            "use crate::analyzer::CodeUnitIndex;",
            &ALL_CALLERS,
        );
    }

    #[test]
    #[hardwon("2cb71a73a409: a direct re-export must preserve the impl trait owner")]
    fn a_cross_crate_override_does_not_tie_through_a_direct_reexport() {
        assert_override_alone(
            "pub mod java;\npub use core_crate::analyzer::code_unit_index::CodeUnitIndex;\n",
            "use crate::analyzer::CodeUnitIndex;",
            &ALL_CALLERS,
        );
    }

    /// A `#[cfg(test)] mod` beside the impl leaves a placement gap in the
    /// file; it does not make the override tie.
    #[test]
    #[hardwon("2cb71a73a409: cfg test modules must not change cross-crate override identity")]
    fn a_cross_crate_override_does_not_tie_beside_a_cfg_test_module() {
        assert_override_alone(
            MODULE_IMPORT_REEXPORT,
            "#[cfg(test)]\nmod tests;\nuse crate::analyzer::CodeUnitIndex;",
            &ALL_CALLERS,
        );
    }

    /// A qualified item macro beside the impl could add an inherent
    /// `get_definitions`, so the answer is not proven, but the override still
    /// does not tie with the declaration it overrides.
    #[test]
    #[hardwon("2cb71a73a409: a qualified item macro must not create a false trait candidate")]
    fn a_cross_crate_override_does_not_tie_beside_a_qualified_item_macro() {
        assert_override_alone(
            "pub mod java;\nmacro_rules! fwd { ($t:ty) => { impl $t { pub fn extra(&self) {} } }; }\npub(crate) use fwd;\nuse core_crate::analyzer::{code_unit_index};\npub use code_unit_index::CodeUnitIndex;\n",
            "crate::analyzer::fwd!(JavaAnalyzer);\nuse crate::analyzer::CodeUnitIndex;",
            &ALL_CALLERS,
        );
    }

    /// A lookup a request demands in a file of a crate it is not made on
    /// behalf of, through that file's own `crate::` route, answers incomplete.
    /// Here an integration test calls `make().spin()`, and `make`'s return
    /// type is spelled `crate::widget::Widget` in the library; the test's
    /// request compiles no route for the library's `crate::`. The lookup used
    /// to claim a complete absence, so the call answered `NoDefinition`.
    #[test]
    #[hardwon("2cb71a73a409: an unbridged dependency root cannot prove absence")]
    fn a_lookup_through_another_crates_root_is_incomplete_not_absent() {
        let files: Vec<(&str, &str)> = vec![
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"analysis\"]\nresolver = \"2\"\n",
            ),
            (
                "analysis/Cargo.toml",
                "[package]\nname = \"analysis\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "analysis/src/lib.rs",
                "pub mod widget;\npub fn make() -> crate::widget::Widget {\n    crate::widget::Widget\n}\n",
            ),
            (
                "analysis/src/widget.rs",
                "pub struct Widget;\nimpl Widget {\n    pub fn spin(&self) {}\n}\n",
            ),
            (
                "analysis/tests/t.rs",
                "fn caller() {\n    analysis::make().spin();\n}\n",
            ),
        ];
        let outcome = qualified_member_outcome(&files, "analysis/tests/t.rs", "make().spin");
        assert_eq!(
            outcome.status,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete,
            "{outcome:?}"
        );
    }

    const TDIM_FROM_IMPLS: &str = "pub struct Symbol;\npub struct TDim;\nimpl From<Symbol> for TDim {\n    fn from(s: Symbol) -> TDim {\n        TDim\n    }\n}\nimpl<'a> From<&'a Symbol> for TDim {\n    fn from(s: &'a Symbol) -> TDim {\n        TDim\n    }\n}\nmacro_rules! from_i {\n    ($i: ty) => {\n        impl From<$i> for TDim {\n            fn from(v: $i) -> TDim {\n                TDim\n            }\n        }\n    };\n}\nfrom_i!(i32);\nfrom_i!(i64);\n";

    /// Several impls of one trait the rows cannot name (`From`, from std) for
    /// one self type are not an E0034 tie: they may be impls of one generic
    /// trait, and rustc picks between them by the argument's type. When the
    /// arguments cannot decide it, the answer keeps the candidates and says
    /// it is not decided. Found by the point-answer census (2026-09-24): 81
    /// tract `TDim::from` sites answered a tie between `impl From<Symbol> for
    /// TDim` and `impl From<&Symbol> for TDim`, beside `from_i!`'s impls.
    #[test]
    #[hardwon("140ac61e6887: impls of one unnameable trait were reported as an E0034 tie")]
    fn impls_of_one_unnameable_trait_are_undecided_not_a_tie() {
        for call in [
            "fn caller() {\n    let d = TDim::from(12);\n}\n",
            "fn caller(s: Symbol) {\n    let d = TDim::from(s);\n}\n",
        ] {
            let source = format!("{TDIM_FROM_IMPLS}{call}");
            let outcome = qualified_member_outcome(&[("t.rs", &source)], "t.rs", "TDim::from");
            let mut signatures = outcome
                .definitions
                .iter()
                .map(|unit| unit.signature().unwrap_or_default().to_owned())
                .collect::<Vec<_>>();
            signatures.sort();
            assert_eq!(
                signatures,
                vec![
                    "impl From<&'a Symbol> for TDim::fn from(s: &'a Symbol) -> TDim { ... }"
                        .to_owned(),
                    "impl From<Symbol> for TDim::fn from(s: Symbol) -> TDim { ... }".to_owned(),
                ],
                "{call}: {outcome:?}"
            );
            assert_eq!(
                outcome.status,
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete,
                "{call}: {outcome:?}"
            );
            assert!(
                outcome.diagnostics.iter().all(|diagnostic| {
                    diagnostic.kind != "unordered_candidates"
                        && !diagnostic.message.contains("inconsistent_precedence")
                }),
                "{call}: {outcome:?}"
            );
        }
    }

    /// The argument decides among impls of one unnameable trait when the
    /// coercion filter proves every other impl's parameter cannot take it:
    /// a `u8` value binds no `&str` parameter.
    #[test]
    #[hardwon("140ac61e6887: argument evidence must narrow impls of one unnameable trait")]
    fn the_argument_decides_among_impls_of_one_unnameable_trait() {
        let source = "pub struct W;\nimpl From<u8> for W {\n    fn from(v: u8) -> W {\n        W\n    }\n}\nimpl<'a> From<&'a str> for W {\n    fn from(v: &'a str) -> W {\n        W\n    }\n}\n\nfn caller(x: u8) {\n    let w = W::from(x);\n}\n";
        let outcome = qualified_member_outcome(&[("t.rs", source)], "t.rs", "W::from");
        let signatures = outcome
            .definitions
            .iter()
            .map(|unit| unit.signature().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            signatures,
            vec!["impl From<u8> for W::fn from(v: u8) -> W { ... }".to_owned()],
            "{outcome:?}"
        );
        assert_eq!(
            outcome.status,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved,
            "{outcome:?}"
        );
    }

    /// Two traits that both declare `import_statements`, each implemented for
    /// `JavascriptAnalyzer` in another crate, and an integration test that
    /// calls the method with `imports` in scope. `core-crate` declares
    /// `IAnalyzer` in `iface` and `JsTsSource` in `source`.
    fn trait_scope_outcome(imports: &str) -> Vec<String> {
        let test = format!(
            "{imports}\nuse analysis::JavascriptAnalyzer;\n\nfn caller(analyzer: JavascriptAnalyzer) {{\n    analyzer.import_statements();\n}}\n"
        );
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"core\", \"analysis\"]\nresolver = \"2\"\n",
            ),
            (
                "core/Cargo.toml",
                "[package]\nname = \"core-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("core/src/lib.rs", "pub mod iface;\npub mod source;\n"),
            (
                "core/src/iface.rs",
                "pub trait IAnalyzer {\n    fn import_statements(&self) -> u8;\n}\n",
            ),
            (
                "core/src/source.rs",
                "pub trait JsTsSource {\n    fn import_statements(&self) -> u8;\n}\n",
            ),
            (
                "analysis/Cargo.toml",
                "[package]\nname = \"analysis\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore-crate = { path = \"../core\" }\n",
            ),
            (
                "analysis/src/lib.rs",
                "use core_crate::iface::IAnalyzer;\nuse core_crate::source::JsTsSource;\n\npub struct JavascriptAnalyzer;\n\nimpl JsTsSource for JavascriptAnalyzer {\n    fn import_statements(&self) -> u8 {\n        1\n    }\n}\n\nimpl IAnalyzer for JavascriptAnalyzer {\n    fn import_statements(&self) -> u8 {\n        2\n    }\n}\n",
            ),
            ("analysis/tests/t.rs", test.as_str()),
        ];
        let outcome =
            qualified_member_outcome(&files, "analysis/tests/t.rs", "analyzer.import_statements");
        let mut signatures = outcome
            .definitions
            .iter()
            .map(|unit| unit.signature().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        signatures.sort();
        let tie = outcome.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "unordered_candidates"
                || diagnostic.message.contains("inconsistent_precedence")
        });
        signatures.push(format!("tie={tie}"));
        signatures
    }

    const IANALYZER_ITEM: &str =
        "impl IAnalyzer for JavascriptAnalyzer::fn import_statements(&self) -> u8 { ... }";
    const JSTS_ITEM: &str =
        "impl JsTsSource for JavascriptAnalyzer::fn import_statements(&self) -> u8 { ... }";

    /// rustc considers a trait's method for a method call only when the trait
    /// is in scope where the call is written. With `IAnalyzer` imported and
    /// `JsTsSource` not, the call is `IAnalyzer`'s. Found by the point-answer
    /// census (2026-09-24): Bifrost's JavaScript and TypeScript import tests
    /// answered a tie between the two.
    #[test]
    #[hardwon("6b483a993525: an out of scope trait method was admitted as a candidate")]
    fn a_trait_method_out_of_scope_at_the_call_is_not_a_candidate() {
        assert_eq!(
            trait_scope_outcome("use core_crate::iface::IAnalyzer;"),
            vec![IANALYZER_ITEM.to_owned(), "tie=false".to_owned()]
        );
    }

    /// With both traits in scope the call is rustc's E0034, and stays a tie.
    #[test]
    #[hardwon("6b483a993525: scope filtering must preserve the real E0034 tie")]
    fn two_trait_methods_in_scope_at_the_call_stay_a_tie() {
        assert_eq!(
            trait_scope_outcome(
                "use core_crate::iface::IAnalyzer;\nuse core_crate::source::JsTsSource;"
            ),
            vec![
                IANALYZER_ITEM.to_owned(),
                JSTS_ITEM.to_owned(),
                "tie=true".to_owned()
            ]
        );
    }

    /// A glob import brings a trait into scope as a named import does.
    #[test]
    #[hardwon("6b483a993525: a trait introduced by a glob import was omitted")]
    fn a_trait_in_scope_through_a_glob_import_is_a_candidate() {
        assert_eq!(
            trait_scope_outcome("use core_crate::iface::*;"),
            vec![IANALYZER_ITEM.to_owned(), "tie=false".to_owned()]
        );
    }

    /// A test module two packages' integration tests splice in with
    /// `include!`, each host naming the dependency's items through a glob
    /// import (tract's `api/tests/mobilenet/mod.rs`). The spliced file's
    /// lookups are lowered in the host's stage, so the context anchors they
    /// select decode to that staged catalog. The anchor check accepted only
    /// a persisted catalog and failed every point request in the file with a
    /// store error (678 tract sites in the point-answer census, 2026-09-24).
    #[test]
    #[hardwon("b29b68d51e93: included source used the wrong staged catalog at its host")]
    fn an_include_spliced_module_resolves_through_its_hosts_glob_imports() {
        for both_hosts in [false, true] {
            let mut files = vec![
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"api/rs\", \"api/proxy\"]\nresolver = \"2\"\n",
                ),
                (
                    "api/rs/Cargo.toml",
                    "[package]\nname = \"tract\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "api/rs/src/lib.rs",
                    "pub struct Thing;\nimpl Thing {\n    pub fn make() -> Thing {\n        Thing\n    }\n}\n",
                ),
                (
                    "api/proxy/Cargo.toml",
                    "[package]\nname = \"tract-proxy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ntract = { path = \"../rs\" }\n",
                ),
                ("api/proxy/src/lib.rs", "pub use tract::Thing;\n"),
                (
                    "api/tests/mobilenet/mod.rs",
                    "fn build() -> Thing {\n    Thing::make()\n}\n",
                ),
                (
                    "api/rs/tests/mobilenet.rs",
                    "use tract::*;\n\ninclude!(\"../../tests/mobilenet/mod.rs\");\n",
                ),
            ];
            if both_hosts {
                files.push((
                    "api/proxy/tests/mobilenet.rs",
                    "use tract_proxy::*;\n\ninclude!(\"../../tests/mobilenet/mod.rs\");\n",
                ));
            }
            let outcome =
                qualified_member_outcome(&files, "api/tests/mobilenet/mod.rs", "Thing::make");
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.short_name().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(names, vec!["Thing.make".to_owned()], "{outcome:?}");
            assert_eq!(
                outcome.status,
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved,
                "{outcome:?}"
            );
        }
    }

    /// A trait whose body writes `Self::` gets a `Self` lower bound through a
    /// reference the producer writes to the trait's own name. That reference
    /// is the producer's device, not something a user wrote, so it publishes
    /// no range: no reference row spans the trait (the point-answer census
    /// found 31 such rows answering `invalid_location`), and the `Self::`
    /// path still resolves through the bound.
    #[test]
    #[hardwon("f2faba63346c: a synthetic Self lower bound published a fake source span")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_traits_self_lower_bound_publishes_no_reference_row() {
        let source = "pub trait Model {\n    type Fact;\n    fn fact(&self) -> Self::Fact;\n}\n";
        let outcome = qualified_member_outcome(&[("t.rs", source)], "t.rs", "Self::Fact");
        let names = outcome
            .definitions
            .iter()
            .map(|unit| unit.short_name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["Model.Fact".to_owned()], "{outcome:?}");

        let project = InlineTestProject::new().file("t.rs", source).build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.read_conn().unwrap();
        let spans = conn
            .prepare(
                "SELECT count(*) FROM resolution_sites WHERE role=0 AND start_byte=0 AND end_byte=?1",
            )
            .unwrap()
            .query_row([source.trim_end().len()], |row| row.get::<_, i64>(0))
            .unwrap();
        assert_eq!(spans, 0, "a reference row spans the trait declaration");
    }

    const RECEIVER_SHAPES: &str = "pub struct T;\nimpl T {\n    pub fn b(&self) -> u8 {\n        1\n    }\n}\npub struct S {\n    pub ts: Vec<T>,\n}\nimpl S {\n    pub fn maybe(&self) -> Result<T, ()> {\n        Ok(T)\n    }\n    pub fn opt(&self) -> Option<T> {\n        None\n    }\n}\n";

    /// `value?.member()` takes the member on the operand's value with one
    /// `Result` or `Option` layer removed, as a `?` let initializer does. The
    /// receiver slot had no producer, and the answer was incomplete with
    /// `missing-slot-producer` (the point-answer census, 2026-09-24).
    #[test]
    #[hardwon("365b87dd9c25: try receiver slots lost their operand producer")]
    fn a_try_receiver_reaches_the_unwrapped_values_member() {
        for body in [
            "fn f(s: S) -> Result<(), ()> { s.maybe()?.b(); Ok(()) }",
            "fn f(s: S) -> Option<()> { s.opt()?.b(); None }",
        ] {
            let source = format!("{RECEIVER_SHAPES}{body}\n");
            let outcome = qualified_member_outcome(&[("t.rs", &source)], "t.rs", "?.b");
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.short_name().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(names, vec!["T.b".to_owned()], "{body}: {outcome:?}");
            assert_eq!(
                outcome.status,
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved,
                "{body}: {outcome:?}"
            );
        }
    }

    /// An index receiver has no value type the producer models, so the
    /// member answers incomplete, and the reason is the receiver slot's own
    /// unsupported-expression gap, a fragment-local reason, not the
    /// operation's `missing-slot-producer` service reason.
    #[test]
    #[hardwon("365b87dd9c25: an index receiver reported the wrong incomplete reason")]
    fn an_index_receivers_member_names_its_unsupported_receiver() {
        let source = format!("{RECEIVER_SHAPES}fn f(s: S) {{ s.ts[0].b(); }}\n");
        let outcome = qualified_member_outcome(&[("t.rs", &source)], "t.rs", "].b");
        assert!(outcome.definitions.is_empty(), "{outcome:?}");
        assert_eq!(
            outcome.status,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete,
            "{outcome:?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.message.contains("SemanticId#op:")),
            "the reason is the slot's own gap: {outcome:?}"
        );
    }

    /// A method on the result of `into()` over an `impl Into<PathBuf>` value
    /// is not a decided absence: `NormalizePath::normalize` is implemented
    /// for `PathBuf` and rustc calls it. `Into` is a prelude name, so the
    /// bound, the value's type and the conversion's result are open, not
    /// empty. Found by the missing-slot-producer re-sweep (2026-09-25): 46
    /// sites such as Bifrost's `root.into().canonicalize()?.normalize()`
    /// answered `NoDefinition`.
    #[test]
    fn a_member_on_an_into_conversion_is_not_a_decided_absence() {
        let lib = "use std::path::PathBuf;\npub trait NormalizePath {\n    fn normalize(self) -> PathBuf;\n}\nimpl NormalizePath for PathBuf {\n    fn normalize(self) -> PathBuf {\n        self\n    }\n}\npub fn f(p: impl Into<PathBuf>) {\n    let c = p.into();\n    c.normalize();\n}\n";
        let outcome = prelude_outcome("2021", lib, "c.normalize");
        assert_ne!(
            outcome.status,
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::NoDefinition,
            "{outcome:?}"
        );
    }

    /// Opaque external type identities travel through normal type transfers.
    /// They can name a candidate but never prove external member completeness.
    #[test]
    #[hardwon("0f37730c3963: external import identity was lost through receiver type flow")]
    fn a_workspace_impl_for_an_external_type_supplies_the_receivers_member() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        let head = "use std::path::PathBuf;\npub trait NormalizePath {\n    fn normalize(&self) -> u8;\n}\nimpl NormalizePath for PathBuf {\n    fn normalize(&self) -> u8 { 7 }\n}\n";
        for (body, expected) in [
            ("pub fn f(c: PathBuf) { c.normalize(); }", 1),
            (
                "pub fn f(p: impl Into<PathBuf>) { let c: PathBuf = p.into(); c.normalize(); }",
                1,
            ),
            ("pub fn f(c: &PathBuf) { c.normalize(); }", 1),
            ("pub fn f(c: Box<PathBuf>) { c.normalize(); }", 1),
            ("pub fn f(c: Option<PathBuf>) { c.normalize(); }", 0),
            ("pub fn f(c: *const PathBuf) { c.normalize(); }", 0),
            (
                "pub fn f(value: Option<PathBuf>) { let c = value.unwrap(); c.normalize(); }",
                1,
            ),
        ] {
            let outcome = prelude_outcome("2021", &format!("{head}{body}\n"), "c.normalize");
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.fq_name())
                .collect::<Vec<_>>();
            assert_ne!(
                outcome.status,
                DefinitionLookupStatus::Resolved,
                "{body}: {outcome:?}"
            );
            assert_eq!(names.len(), expected, "{body}: {outcome:?}");
            if expected != 0 {
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::Incomplete,
                    "{outcome:?}"
                );
                assert!(names[0].ends_with("PathBuf.normalize"), "{body}: {names:?}");
            }
        }
    }

    #[test]
    #[hardwon("0f37730c3963: external aliases and same-spelled local types shared an identity")]
    fn external_subject_identity_keeps_aliases_and_unrelated_bindings_distinct() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        for (source, expected) in [
            (
                "use std::path::PathBuf as Buffer; trait N { fn normalize(&self); } impl N for Buffer { fn normalize(&self) {} } fn f(c: Buffer) { c.normalize(); }",
                1,
            ),
            (
                "mod left { use std::path::PathBuf; pub trait N { fn normalize(&self); } impl N for PathBuf { fn normalize(&self) {} } } mod right { use std::ffi::PathBuf; use crate::left::N; fn f(c: PathBuf) { c.normalize(); } }",
                0,
            ),
            (
                "use std::path::PathBuf; mod hidden { use super::PathBuf; pub trait N { fn normalize(&self); } impl N for PathBuf { fn normalize(&self) {} } } fn f(c: PathBuf) { c.normalize(); }",
                0,
            ),
            (
                "use std::path::PathBuf; mod visible { use super::PathBuf; pub trait N { fn normalize(&self); } impl N for PathBuf { fn normalize(&self) {} } } use visible::N; fn f(c: PathBuf) { c.normalize(); }",
                1,
            ),
        ] {
            let outcome = prelude_outcome("2021", source, "c.normalize");
            assert_ne!(
                outcome.status,
                DefinitionLookupStatus::Resolved,
                "{source}: {outcome:?}"
            );
            assert_eq!(outcome.definitions.len(), expected, "{source}: {outcome:?}");
        }
    }

    /// The status and boundary names a point answer gives `path` in a crate
    /// of `edition` whose root file is `lib`.
    fn prelude_outcome(
        edition: &str,
        lib: &str,
        path: &str,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome {
        let manifest =
            format!("[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"{edition}\"\n");
        qualified_member_outcome(
            &[("Cargo.toml", manifest.as_str()), ("src/lib.rs", lib)],
            "src/lib.rs",
            path,
        )
    }

    /// The crate-edition-2021 point answer for the identifier that follows the
    /// `@` marker of `marked`; the marker is not part of the source.
    fn marked_prelude_outcome(
        marked: &str,
    ) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome {
        let (lib, start, end) = marked_identifier(marked);
        let manifest = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        outcome_at_bytes(
            &[("Cargo.toml", manifest), ("src/lib.rs", lib.as_str())],
            "src/lib.rs",
            start,
            end,
        )
    }

    fn marked_identifier(marked: &str) -> (String, usize, usize) {
        let start = marked.find('@').expect("the fixture marks its identifier");
        let lib = marked.replacen('@', "", 1);
        let end = start
            + lib[start..]
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .expect("an identifier ends before the end of the file");
        (lib, start, end)
    }

    /// Whether the resolver proved that the name reaches the std prelude: every
    /// incomplete reason is a boundary with `StdPrelude` provenance.
    fn reaches_std_prelude(
        outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason, RustOpenBoundaryKind,
        };
        outcome
            .incomplete_evidence
            .as_ref()
            .is_some_and(|evidence| {
                matches!(&evidence.completion, ResolutionCompletion::Incomplete(reasons)
                if !reasons.is_empty() && reasons.iter().all(|reason| matches!(
                    reason,
                    ResolutionIncompleteReason::OpenBoundary {
                        provenance: Some(provenance), ..
                    } if provenance.kind == RustOpenBoundaryKind::StdPrelude
                )))
            })
    }

    fn has_prelude_diagnostic(
        outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
    ) -> bool {
        outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "rust_prelude_item")
    }

    #[test]
    #[hardwon("#22607: bare names resolved to trait members instead of imports or the prelude")]
    fn trait_members_do_not_bind_bare_names() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::{
            NoDefinition, UnresolvableImportBoundary,
        };
        for (marked, expected, prelude) in [
            (
                "use std::future::Future; pub trait Service { type Future: @Future<Output = ()>; }",
                UnresolvableImportBoundary,
                false,
            ),
            // Future enters the prelude in edition 2024, after this fixture's edition.
            (
                "pub trait Service { type Future: @Future<Output = ()>; }",
                NoDefinition,
                false,
            ),
            (
                "pub trait Msg { type Result; fn run(&self) -> @Result<Self::Result, ()>; }",
                UnresolvableImportBoundary,
                true,
            ),
            (
                "pub trait R { fn drop(&self); fn close(&self, v: Vec<u8>) { @drop(v) } }",
                UnresolvableImportBoundary,
                true,
            ),
        ] {
            let outcome = marked_prelude_outcome(marked);
            assert_eq!(outcome.status, expected, "{marked}: {outcome:?}");
            assert!(outcome.definitions.is_empty(), "{outcome:?}");
            assert!(outcome.lexical_definition.is_none(), "{outcome:?}");
            assert_eq!(has_prelude_diagnostic(&outcome), prelude, "{outcome:?}");
        }
    }

    /// A binding that is nearer than the prelude wins, in its own namespace:
    /// a parameter, a `let`, a local item, a generic parameter, a block-local
    /// binding of an outer block, and a module's unit or tuple struct. The
    /// prelude then contributes neither a boundary nor a diagnostic.
    #[test]
    #[hardwon("#22607: a local binding named like a prelude item answered with the prelude item")]
    fn a_nearer_binding_shadows_the_prelude() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved;
        for (marked, lexical, definition) in [
            (
                "pub fn f(drop: fn(i32)) { @drop(1); }\n",
                Some("Parameter"),
                None,
            ),
            (
                "pub fn f() { let drop = |_x: i32| {}; @drop(1); }\n",
                Some("LocalVariable"),
                None,
            ),
            (
                "pub fn f() { let drop = 1; { @drop; } }\n",
                Some("LocalVariable"),
                None,
            ),
            (
                "pub fn f() { fn drop(_x: i32) {} @drop(1); }\n",
                Some("BlockLocalItem"),
                None,
            ),
            ("pub fn f<Vec>(v: @Vec) {}\n", Some("TypeParameter"), None),
            (
                "struct Vec;\npub fn f(v: @Vec) {}\n",
                None,
                Some("demo.Vec"),
            ),
            (
                "struct Some(u8);\npub fn f() { @Some(1); }\n",
                None,
                Some("demo.Some"),
            ),
            (
                "mod m { pub fn drop(_: i32) {} } fn f() { use m::drop; @drop(1); }\n",
                None,
                Some("demo.m.drop"),
            ),
            (
                "mod m { pub fn drop(_: i32) {} } fn f() { use m::*; @drop(1); }\n",
                None,
                Some("demo.m.drop"),
            ),
            (
                "mod m { pub struct Vec; } fn f() { use m::Vec; let _: @Vec; }\n",
                None,
                Some("demo.m.Vec"),
            ),
            (
                "mod m { pub struct Vec; } fn f() { use m::*; let _: @Vec; }\n",
                None,
                Some("demo.m.Vec"),
            ),
            (
                "mod m { pub fn Some(_: i32) {} } fn f() { use m::Some; @Some(1); }\n",
                None,
                Some("demo.m.Some"),
            ),
            (
                "mod m { pub fn Some(_: i32) {} } fn f() { use m::*; @Some(1); }\n",
                None,
                Some("demo.m.Some"),
            ),
        ] {
            let outcome = marked_prelude_outcome(marked);
            assert_eq!(outcome.status, Resolved, "{marked}: {outcome:?}");
            assert!(!has_prelude_diagnostic(&outcome), "{marked}: {outcome:?}");
            assert_eq!(
                outcome
                    .lexical_definition
                    .as_ref()
                    .map(|lexical| format!("{:?}", lexical.kind)),
                lexical.map(str::to_owned),
                "{marked}: {outcome:?}"
            );
            assert_eq!(
                outcome
                    .definitions
                    .iter()
                    .map(|unit| unit.fq_name())
                    .collect::<Vec<_>>(),
                definition
                    .map(str::to_owned)
                    .into_iter()
                    .collect::<Vec<_>>(),
                "{marked}: {outcome:?}"
            );
        }
    }

    #[test]
    #[hardwon("#22607: the prelude hid a match arm binding named drop")]
    fn a_match_arm_binding_is_a_candidate_for_its_body() {
        for marked in [
            "fn f(a: fn(i32)) { match a { drop => @drop(1) } }\n",
            "fn f(a: fn(i32)) { match a { drop => { @drop(1) } } }\n",
        ] {
            let outcome = marked_prelude_outcome(marked);
            let lexical = outcome
                .lexical_definition
                .as_ref()
                .expect("match arm binder");
            assert_eq!(
                lexical.kind,
                brokk_bifrost_core::analyzer::model::DeclarationKind::PatternVariable,
                "{marked}: {outcome:?}"
            );
            assert!(!reaches_std_prelude(&outcome), "{marked}: {outcome:?}");
        }
    }

    #[test]
    fn a_pattern_path_keeps_its_imported_variant_in_the_body() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved;
        let outcome = marked_prelude_outcome(
            "enum E { None } use E::None; fn f(x: E) -> E { match x { None => @None } }\n",
        );
        assert_eq!(outcome.status, Resolved, "{outcome:?}");
        assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
        assert_eq!(outcome.definitions[0].fq_name(), "demo.E.None");
    }

    /// A binding the name does not reach leaves the prelude in force: another
    /// namespace (`let Vec` is a value and `Vec<u8>` a type, a brace struct has
    /// no value constructor), or a `let` that follows the use. The answer still
    /// names the prelude item, and only the proof that nothing nearer exists is
    /// withheld where the producer cannot tell the cases apart.
    #[test]
    fn a_binding_that_does_not_reach_the_name_leaves_the_prelude() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::UnresolvableImportBoundary;
        for (marked, proven) in [
            ("pub fn f() { @drop(1); }\n", true),
            ("pub fn f() { let _ = @Some(1); }\n", true),
            // No scope binds the name, so the generated-item gap of the
            // external derive never enters the lookup.
            (
                "#[derive(serde::Serialize)] pub struct S;\npub fn f() { @drop(1); }\n",
                true,
            ),
            (
                "pub fn f() { let Vec = 1; let _: @Vec<u8> = Vec::new(); }\n",
                false,
            ),
            ("struct Some {}\npub fn f() { let _ = @Some(1); }\n", false),
            ("pub fn f() { @drop(1); let drop = 1; }\n", false),
            (
                "fn f(x: Option<Option<u8>>) -> Option<u8> { match x { Some(None) => @None, _ => None } }\n",
                false,
            ),
            (
                "fn f(x: (Option<u8>,Option<u8>)) -> Option<u8> { match x { (None,None) => @None, _ => None } }\n",
                false,
            ),
            (
                "fn f(x: Result<Option<u8>,()>) -> Option<u8> { match x { Ok(None) => @None, _ => None } }\n",
                false,
            ),
        ] {
            let outcome = marked_prelude_outcome(marked);
            assert_eq!(
                outcome.status, UnresolvableImportBoundary,
                "{marked}: {outcome:?}"
            );
            assert!(has_prelude_diagnostic(&outcome), "{marked}: {outcome:?}");
            assert_eq!(
                reaches_std_prelude(&outcome),
                proven,
                "{marked}: {outcome:?}"
            );
        }
    }

    /// The std `drop` proof that guards the inert-drop analysis must not accept a
    /// call that a nearer binding of the name answers: a user function of that
    /// name would then be treated as `core::mem::drop` and its findings hidden.
    #[test]
    #[hardwon("#22607: a parameter named like a prelude function was treated as the std item")]
    fn a_nearer_binding_is_not_the_standard_drop() {
        for (marked, standard_drop) in [
            ("pub fn f() { @drop(1); }\n", true),
            // No scope binds the name, so the generated-item gap of the
            // external derive never enters the lookup.
            (
                "#[derive(serde::Serialize)] pub struct S;\npub fn f() { @drop(1); }\n",
                true,
            ),
            ("pub fn f(drop: fn(i32)) { @drop(1); }\n", false),
            ("pub fn f() { let drop = |_: i32| (); @drop(1); }\n", false),
            ("pub fn f() { fn drop(_: i32) {} @drop(1); }\n", false),
        ] {
            let (lib, start, end) = marked_identifier(marked);
            assert_eq!(
                standard_drop_call(&lib, start, end),
                standard_drop,
                "{marked}: {:?}",
                marked_prelude_outcome(marked)
            );
        }
    }

    /// The consumer proof that a call at `start..end` (an identifier followed
    /// by its argument list) is the std `drop`.
    fn standard_drop_call(lib: &str, start: usize, end: usize) -> bool {
        let manifest = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        let project = InlineTestProject::new()
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", lib)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        let call_end = end
            + lib[end..]
                .find(')')
                .expect("the fixture calls the marked name")
            + 1;
        let (proven, cause) = brokk_bifrost_rust_analysis::rust_call_is_standard_drop(
            workspace.analyzer(),
            &project.file("src/lib.rs"),
            lib,
            brokk_bifrost_core::analyzer::Range {
                start_byte: start,
                end_byte: call_end,
                start_line: 0,
                end_line: 0,
            },
        );
        assert_eq!(cause, None);
        proven
    }

    #[test]
    #[hardwon("#22607: a parameter pattern shadowed an imported unit variant in the body")]
    fn bare_names_keep_visible_paths_despite_patterns_or_members() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::{
            Resolved, UnresolvableImportBoundary,
        };
        for (marked, target) in [
            (
                "fn None() {} fn f() { @None(); let None = 1; }",
                "demo.None",
            ),
            (
                "fn drop(_: u8) {} pub trait R { fn drop(&self); fn close(&self) { @drop(1) } }",
                "demo.drop",
            ),
            (
                "mod m { pub struct Unit; } use m::Unit as drop; fn f(drop: drop) -> drop { @drop }",
                "demo.m.Unit",
            ),
            (
                "mod m { pub const drop: i32 = 1; } use m::drop; fn f(x: Option<i32>) -> i32 { match x { Some(drop) => @drop, _ => 0 } }",
                "demo.m.drop",
            ),
            (
                "mod m { pub const drop: i32 = 1; } use m::*; fn f(x: Option<i32>) -> i32 { match x { Some(drop) => @drop, _ => 0 } }",
                "demo.m.drop",
            ),
            (
                "pub enum E { None } use E::None; pub fn f(x: E) -> E { type None = i32; match x { None => @None } }",
                "demo.E.None",
            ),
            (
                "enum E { None } use E::None; trait T { const None: i32 = 0; fn f() -> E { @None } }",
                "demo.E.None",
            ),
            (
                "pub enum E { None } use E::None; pub fn f(None: E) -> E { @None }",
                "demo.E.None",
            ),
            (
                "struct None; fn f(None: None) -> None { @None }",
                "demo.None",
            ),
        ] {
            let outcome = marked_prelude_outcome(marked);
            assert_eq!(outcome.status, Resolved, "{outcome:?}");
            assert!(outcome.lexical_definition.is_none(), "{outcome:?}");
            assert_eq!(outcome.definitions.len(), 1, "{outcome:?}");
            assert_eq!(outcome.definitions[0].fq_name(), target);
        }
        let parameter = marked_prelude_outcome("pub fn f(drop: fn(i32)) { println!(); @drop(1); }");
        assert_eq!(parameter.status, Resolved, "{parameter:?}");
        assert!(parameter.definitions.is_empty() && !has_prelude_diagnostic(&parameter));
        assert_eq!(
            format!(
                "{:?}",
                parameter.lexical_definition.expect("parameter").kind
            ),
            "Parameter"
        );
        let constant = marked_prelude_outcome(
            "const None: i32 = 42; fn f(x: Option<i32>) -> i32 { match x { Some(None) => @None, _ => 0 } }",
        );
        assert_eq!(constant.status, Resolved, "{constant:?}");
        assert_eq!(constant.definitions[0].fq_name(), "demo._module_.None");
        let variant = marked_prelude_outcome(
            "fn f(x: Option<Option<u8>>) -> Option<u8> { match x { Some(None) => @None, _ => None } }",
        );
        assert_eq!(variant.status, UnresolvableImportBoundary, "{variant:?}");
        assert!(variant.lexical_definition.is_none() && has_prelude_diagnostic(&variant));
        // A later pattern does not invalidate an earlier prelude answer.
        // The two local unit structs still lack selected pattern lookup.
        for marked in [
            "mod m {} fn f() { use m::*; let _: Option<u8> = @None; let None = None::<u8> else { return }; }",
            "pub enum E { None } pub fn f(x: E) -> E { struct None; match x { None => @None } }",
            "fn g() { struct None; let None = None; @None }",
        ] {
            let outcome = marked_prelude_outcome(marked);
            assert_eq!(
                outcome.status, UnresolvableImportBoundary,
                "{marked}: {outcome:?}"
            );
            assert!(
                outcome.definitions.is_empty() && has_prelude_diagnostic(&outcome),
                "{outcome:?}"
            );
            assert!(!reaches_std_prelude(&outcome), "{outcome:?}");
            assert!(outcome.lexical_definition.is_none(), "{outcome:?}");
        }
    }

    /// An unqualified type or value name that no scope binds falls through to
    /// the crate's implicit std prelude, which Bifrost does not index: an open
    /// boundary, never a proved absence, in type, bound and value positions
    /// alike, and members of a value typed through it are not decided absent.
    #[test]
    #[hardwon("f5fb9c487416: prelude names were incorrectly treated as proved absences")]
    fn a_prelude_name_is_an_unindexed_import_boundary() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::UnresolvableImportBoundary;
        for (lib, path) in [
            ("pub fn f(v: Vec<u8>) {}\n", "Vec"),
            ("pub fn f(p: impl Clone) {}\n", "Clone"),
            ("pub fn f() { let x = Some(1); }\n", "Some"),
            ("pub fn f() { let v = Vec::<u8>::new(); }\n", "Vec"),
            ("pub fn f(p: impl Clone) { p.clone(); }\n", "p.clone"),
            ("pub fn f<P: Clone>(p: P) { p.clone(); }\n", "p.clone"),
            (
                "pub fn f<P>(p: P) where P: Clone { p.clone(); }\n",
                "p.clone",
            ),
        ] {
            let outcome = prelude_outcome("2021", lib, path);
            assert_eq!(
                outcome.status, UnresolvableImportBoundary,
                "{lib}: {outcome:?}"
            );
        }
    }

    /// A lexical binding of a prelude name wins over the prelude, as in rustc.
    /// A struct's private constructor is such a binding in its own module.
    #[test]
    #[hardwon("f5fb9c487416: a local item must shadow its implicit prelude spelling")]
    fn a_local_item_shadows_the_prelude() {
        for (lib, name) in [
            ("pub type A = Vec;\npub struct Vec;\n", "Vec"),
            (
                "pub fn f() { let _ = Some(1); }\nstruct Some(u8);\n",
                "Some",
            ),
            ("pub fn f() { let _ = None; }\nstruct None;\n", "None"),
        ] {
            let outcome = prelude_outcome("2021", lib, name);
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.short_name().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(names, vec![name.to_owned()], "{lib}: {outcome:?}");
            assert_eq!(
                outcome.status,
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved,
                "{lib}: {outcome:?}"
            );
        }
    }

    /// A struct pattern reads the fields its path names: for `E::V { .. }`
    /// that is the variant's own member scope, not the enum's, exactly as a
    /// struct literal writes them. Explicit and shorthand fields alike.
    #[test]
    #[hardwon("#3746: a variant pattern field resolved against the enum scope")]
    fn a_variant_struct_pattern_field_resolves_on_the_variant() {
        for body in [
            "pub fn f(e: E) { let E::V { ty: x } = e; let _ = x; }\n",
            "pub fn f(e: E) { match e { E::V { ty } => { let _ = ty; } } }\n",
        ] {
            let lib = format!("{body}pub enum E {{ V {{ ty: u8 }} }}\n");
            let outcome = prelude_outcome("2021", &lib, "ty");
            let names = outcome
                .definitions
                .iter()
                .map(|unit| unit.fq_name())
                .collect::<Vec<_>>();
            assert_eq!(names, vec!["demo.E.V.ty".to_owned()], "{body}: {outcome:?}");
            assert_eq!(
                outcome.status,
                brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Resolved,
                "{body}: {outcome:?}"
            );
        }
    }

    /// The crate's edition and prelude kind decide the name set: `TryFrom`
    /// joined the prelude in 2021, `#![no_std]` selects core's prelude, which
    /// has `Option` but not `String`, and `#![no_core]` has no prelude.
    #[test]
    #[hardwon("f5fb9c487416: edition and no_std prelude names were classified incorrectly")]
    fn the_crates_edition_and_prelude_kind_select_the_prelude_names() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::NoDefinition;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::UnresolvableImportBoundary;
        for (edition, lib, path, expected) in [
            (
                "2018",
                "pub fn f(v: impl TryFrom<u8>) {}\n",
                "TryFrom",
                NoDefinition,
            ),
            (
                "2021",
                "pub fn f(v: impl TryFrom<u8>) {}\n",
                "TryFrom",
                UnresolvableImportBoundary,
            ),
            (
                "2021",
                "#![no_std]\npub fn f(v: Option<u8>) {}\n",
                "Option",
                UnresolvableImportBoundary,
            ),
            (
                "2021",
                "#![no_std]\npub fn f(v: String) {}\n",
                "String",
                NoDefinition,
            ),
            (
                "2021",
                "#![no_core]\npub fn f(v: Option<u8>) {}\n",
                "Option",
                NoDefinition,
            ),
        ] {
            let outcome = prelude_outcome(edition, lib, path);
            assert_eq!(outcome.status, expected, "{edition} {lib}: {outcome:?}");
        }
    }

    /// Under `#![no_implicit_prelude]` a pattern spelled like a prelude
    /// constructor binds a fresh variable, and rustc resolves the body's
    /// `None` to it, also in a child file whose crate root disables the
    /// prelude. Bifrost keeps such a pattern off the lexical route, so the
    /// body reference is unknown, never a proved absence. An imported `None`
    /// keeps its boundary, and a name nothing binds, which rustc rejects with
    /// E0425, stays a complete absence.
    #[test]
    #[hardwon(
        "#23125: a prelude-spelled binder under no_implicit_prelude answered a complete absence"
    )]
    fn a_disabled_prelude_name_a_binder_may_shadow_is_not_a_proved_absence() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::{
            Incomplete, NoDefinition, UnresolvableImportBoundary,
        };
        let manifest = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        for (lib, child, path, expected) in [
            (
                "#![no_implicit_prelude]\npub struct S { pub None: i32 }\npub struct T { pub v: i32 }\npub fn f(S { None }: S) -> T { T { v:None } }\n",
                None,
                "v:None",
                Incomplete,
            ),
            (
                "#![no_implicit_prelude]\npub mod m;\n",
                Some("pub struct T { pub v: i32 }\npub fn f(None: i32) -> T { T { v:None } }\n"),
                "v:None",
                Incomplete,
            ),
            (
                "#![no_implicit_prelude]\nuse ::core::option::Option::None;\npub struct T { pub v: ::core::option::Option<i32> }\npub fn f() -> T { T { v:None } }\n",
                None,
                "v:None",
                UnresolvableImportBoundary,
            ),
            (
                "#![no_implicit_prelude]\npub struct T { pub v: i32 }\npub fn f() -> T { T { v:None } }\n",
                None,
                "v:None",
                NoDefinition,
            ),
            (
                "#![no_implicit_prelude]\nmod a {}\nuse a::*;\npub struct T { pub v: i32 }\npub fn f() -> T { T { v:missing } }\n",
                None,
                "v:missing",
                NoDefinition,
            ),
        ] {
            let mut files = vec![("Cargo.toml", manifest), ("src/lib.rs", lib)];
            let (caret_file, source) = match child {
                Some(child) => {
                    files.push(("src/m.rs", child));
                    ("src/m.rs", child)
                }
                None => ("src/lib.rs", lib),
            };
            let outcome = qualified_member_outcome(&files, caret_file, path);
            let member = &path[2..];
            let reference = outcome
                .reference
                .as_ref()
                .expect("the caret names a reference");
            assert_eq!(
                (reference.text.as_str(), reference.focus_start_byte),
                (
                    member,
                    source.rfind(member).expect("the body spells the name")
                ),
                "{lib}: {outcome:?}"
            );
            assert!(outcome.definitions.is_empty(), "{lib}: {outcome:?}");
            assert_eq!(outcome.status, expected, "{lib}: {outcome:?}");
        }
    }

    const UNNAMEABLE_TRAIT_TIE: &str = "use std::fmt::Display;\nstruct Service;\ntrait Two {\n    fn fmt(&self) {}\n}\nimpl Display for Service {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        Ok(())\n    }\n}\nimpl Two for Service {}\n\nfn caller(service: Service, f: &mut std::fmt::Formatter<'_>) {\n    service.fmt(f);\n}\n";

    /// An impl item of a trait the rows cannot name (here `std::fmt::Display`)
    /// is one trait candidate among the receiver's others. An in-scope trait
    /// whose default supplies the same method makes the call E0034, and the
    /// answer keeps both candidates with the cause named. With no such trait,
    /// the item answers alone and complete: the rows enumerated every trait the
    /// call site can name, and none supplies the method.
    #[test]
    #[hardwon("21a0f8b34f4a: an unnameable trait item was lost from a real candidate tie")]
    fn an_impl_item_of_an_unnameable_trait_meets_the_nameable_traits() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        let alone = "use std::fmt::Display;\nstruct Service;\nimpl Display for Service {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        Ok(())\n    }\n}\n\nfn caller(service: Service, f: &mut std::fmt::Formatter<'_>) {\n    service.fmt(f);\n}\n";
        let unrelated = "use std::fmt::Display;\nstruct Service;\ntrait Two {\n    fn other(&self) {}\n}\nimpl Display for Service {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        Ok(())\n    }\n}\nimpl Two for Service {}\n\nfn caller(service: Service, f: &mut std::fmt::Formatter<'_>) {\n    service.fmt(f);\n}\n";
        for (label, source) in [("alone", alone), ("unrelated trait", unrelated)] {
            assert_eq!(
                qualified_member_definitions(&[("t.rs", source)], "t.rs", "service.fmt"),
                (
                    DefinitionLookupStatus::Resolved,
                    vec!["Service.fmt".to_owned()]
                ),
                "{label}"
            );
        }

        let outcome =
            qualified_member_outcome(&[("t.rs", UNNAMEABLE_TRAIT_TIE)], "t.rs", "service.fmt");
        let names = outcome
            .definitions
            .iter()
            .map(|unit| unit.short_name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            (outcome.status, names),
            (
                DefinitionLookupStatus::Ambiguous,
                vec!["Service.fmt".to_owned(), "Two.fmt".to_owned()]
            ),
            "{outcome:?}"
        );
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "unordered_candidates"),
            "the ambiguity names its cause: {outcome:?}"
        );
    }

    /// The reverse half: the unnameable trait's impl item and the nameable
    /// trait's default each see the tied call as a usage they cannot prove.
    #[test]
    #[hardwon(
        "21a0f8b34f4a: both candidates in an unnameable-trait tie need unproven reverse edges"
    )]
    fn an_unnameable_trait_items_tie_is_an_unproven_usage_of_each_candidate() {
        for (line, symbol) in [(7, "Service.fmt"), (4, "Two.fmt")] {
            assert_one_unproven_usage(&scan_usages_at(UNNAMEABLE_TRAIT_TIE, line), symbol, 14);
        }
    }
}
