//! Resolution intra-blob references and integrity checks.
use crate::analyzer::Language;
use rusqlite::Connection;

#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub child: &'static str,
    pub parent: &'static str,
    pub child_columns: &'static [&'static str],
    pub parent_columns: &'static [&'static str],
    pub count: i64,
}

#[derive(Clone, Copy)]
pub(super) struct Edge {
    pub(super) child: &'static str,
    pub(super) parent: &'static str,
    pub(super) child_columns: &'static [&'static str],
    pub(super) parent_columns: &'static [&'static str],
    native_language: Option<Language>,
}

pub(super) const EDGES: &[Edge] = &[
    Edge {
        child: "python_binding_guards",
        parent: "resolution_binding_scopes",
        child_columns: &["blob_id", "execution_scope"],
        parent_columns: &["blob_id", "scope"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_binding_imports",
        parent: "resolution_binding_events",
        child_columns: &["blob_id", "binding_event"],
        parent_columns: &["blob_id", "event"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_binding_predicates",
        parent: "resolution_sites",
        child_columns: &["blob_id", "operand"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_member_operations",
        parent: "resolution_sites",
        child_columns: &["blob_id", "receiver_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_member_operations",
        parent: "resolution_sites",
        child_columns: &["blob_id", "callee_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_member_sites",
        parent: "resolution_binding_scopes",
        child_columns: &["blob_id", "scope"],
        parent_columns: &["blob_id", "scope"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_module_registry_writes",
        parent: "resolution_sites",
        child_columns: &["blob_id", "value_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_module_registry_writes",
        parent: "resolution_sites",
        child_columns: &["blob_id", "key_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "python_module_registry_writes",
        parent: "resolution_sites",
        child_columns: &["blob_id", "registry_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binary_operations",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "right_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_binary_operations",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "left_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_binary_operations",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "output_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_binding_directives",
        parent: "resolution_binding_slots",
        child_columns: &["blob_id", "target"],
        parent_columns: &["blob_id", "slot"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_directives",
        parent: "resolution_sites",
        child_columns: &["blob_id", "reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_events",
        parent: "resolution_binding_scopes",
        child_columns: &["blob_id", "execution_scope"],
        parent_columns: &["blob_id", "scope"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_events",
        parent: "resolution_sites",
        child_columns: &["blob_id", "authored"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_events",
        parent: "resolution_sites",
        child_columns: &["blob_id", "target"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_events",
        parent: "resolution_sites",
        child_columns: &["blob_id", "source_reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_observations",
        parent: "resolution_binding_scopes",
        child_columns: &["blob_id", "execution_scope"],
        parent_columns: &["blob_id", "scope"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_observations",
        parent: "resolution_sites",
        child_columns: &["blob_id", "reference"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_scopes",
        parent: "resolution_binding_scopes",
        child_columns: &["blob_id", "parent_scope"],
        parent_columns: &["blob_id", "scope"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_binding_slots",
        parent: "resolution_sites",
        child_columns: &["blob_id", "slot"],
        parent_columns: &["blob_id", "site"],
        native_language: Some(Language::Python),
    },
    Edge {
        child: "resolution_call_arguments",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "value_semantic_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_call_arguments",
        parent: "resolution_call_argument_lists",
        child_columns: &["blob_id", "call_site", "list_ordinal"],
        parent_columns: &["blob_id", "call_site", "list_ordinal"],
        native_language: None,
    },
    Edge {
        child: "resolution_callable_parameter_semantics",
        parent: "resolution_sites",
        child_columns: &["blob_id", "parameter_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_callable_parameter_semantics",
        parent: "resolution_callable_parameter_lists",
        child_columns: &["blob_id", "callable_site", "list_ordinal"],
        parent_columns: &["blob_id", "callable_site", "list_ordinal"],
        native_language: None,
    },
    Edge {
        child: "resolution_closure_literals",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "result_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_closure_literals",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "value_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_closure_members",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_compilation_imports",
        parent: "resolution_root_imports",
        child_columns: &["blob_id", "import_site"],
        parent_columns: &["blob_id", "import_site"],
        native_language: None,
    },
    Edge {
        child: "resolution_declared_type_arguments",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "argument_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_declared_type_arguments",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "owner_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_extension_receivers",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "receiver_type_semantic_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_extension_receivers",
        parent: "resolution_sites",
        child_columns: &["blob_id", "callable_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_function_shape_parameters",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "parameter_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_function_shapes",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "result_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_function_shapes",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "trait_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_function_shapes",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "owner_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_generic_formal_defaults",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "default_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_formal_defaults",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "owner_definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_formals",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "parameter_definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_formals",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "owner_definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_type_alias_parameters",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "target_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_type_alias_parameters",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "parameter_definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_generic_type_alias_parameters",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "alias_definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_go_package_imports",
        parent: "resolution_node_catalog",
        child_columns: &["blob_id", "file_scope_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_go_package_imports",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "spelling_choice_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_go_package_imports",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "definition_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_invocation_roles",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "result_semantic_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_invocation_roles",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "receiver_semantic_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_jvm_alias_owner_segments",
        parent: "resolution_jvm_aliases",
        child_columns: &["blob_id", "alias"],
        parent_columns: &["blob_id", "alias"],
        native_language: None,
    },
    Edge {
        child: "resolution_jvm_aliases",
        parent: "resolution_sites",
        child_columns: &["blob_id", "declaration_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_macro_type_candidates",
        parent: "resolution_semantic_sites",
        child_columns: &["blob_id", "reference_site"],
        parent_columns: &["blob_id", "source_site"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_macro_type_candidates",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "output_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_macro_type_elements",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "element_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: Some(Language::Rust),
    },
    Edge {
        child: "resolution_member_owner_properties",
        parent: "resolution_member_scope_properties",
        child_columns: &[
            "blob_id",
            "owner_definition_semantic_key",
            "owner_scope_head_node_key",
        ],
        parent_columns: &["blob_id", "definition_semantic_key", "scope_head_node_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_named_argument_labels",
        parent: "resolution_sites",
        child_columns: &["blob_id", "reference_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_members",
        parent: "resolution_node_catalog",
        child_columns: &["blob_id", "root_scope_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_members",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "lookup_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_members",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "domain_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_members",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "definition_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_members",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "token_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_object_exports",
        parent: "resolution_node_catalog",
        child_columns: &["blob_id", "package_scope_node_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_object_exports",
        parent: "resolution_sites",
        child_columns: &["blob_id", "member_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_object_exports",
        parent: "resolution_sites",
        child_columns: &["blob_id", "package_object_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_node_catalog",
        child_columns: &["blob_id", "root_scope_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "lookup_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "choice_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "reference_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "domain_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_references",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "token_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_route_segments",
        parent: "resolution_package_routes",
        child_columns: &["blob_id", "package_scope_node_key"],
        parent_columns: &["blob_id", "package_scope_node_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_package_routes",
        parent: "resolution_node_catalog",
        child_columns: &["blob_id", "package_scope_node_key"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_reference_execution_contexts",
        parent: "resolution_sites",
        child_columns: &["blob_id", "callable_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_reference_execution_contexts",
        parent: "resolution_sites",
        child_columns: &["blob_id", "site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_reference_package_contexts",
        parent: "resolution_sites",
        child_columns: &["blob_id", "reference_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_singleton_relations",
        parent: "resolution_sites",
        child_columns: &["blob_id", "enclosing_type_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_singleton_relations",
        parent: "resolution_sites",
        child_columns: &["blob_id", "declaration_site"],
        parent_columns: &["blob_id", "site"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_arguments",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "argument_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_arguments",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "application_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_components",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "component_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_components",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "container_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_productions",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "element_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_type_productions",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "output_slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_underlying_types",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "slot"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
    Edge {
        child: "resolution_underlying_types",
        parent: "resolution_semantic_catalog",
        child_columns: &["blob_id", "definition"],
        parent_columns: &["blob_id", "local_key"],
        native_language: None,
    },
];

fn check_edge(
    conn: &Connection,
    edge: Edge,
    blob: Option<i64>,
) -> rusqlite::Result<Option<Violation>> {
    // Identifiers are code-owned, never supplied by a database or caller.
    let present = edge
        .child_columns
        .iter()
        .map(|c| format!("c.{c} IS NOT NULL"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let matched = edge
        .child_columns
        .iter()
        .zip(edge.parent_columns)
        .map(|(c, p)| format!("p.{p}=c.{c}"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let filter = if blob.is_some() {
        " AND c.blob_id=?1"
    } else {
        ""
    };
    let sql = format!(
        "SELECT count(*) FROM {} c WHERE {present}{filter} AND NOT EXISTS (SELECT 1 FROM {} p WHERE {matched})",
        edge.child, edge.parent
    );
    let mut statement = conn.prepare_cached(&sql)?;
    let count: i64 = if let Some(blob) = blob {
        statement.query_row([blob], |row| row.get(0))?
    } else {
        statement.query_row([], |row| row.get(0))?
    };
    Ok((count != 0).then_some(Violation {
        child: edge.child,
        parent: edge.parent,
        child_columns: edge.child_columns,
        parent_columns: edge.parent_columns,
        count,
    }))
}

/// Enumerate violations of the intra-blob references formerly enforced by SQLite.
#[cfg(any(test, feature = "test-support"))]
pub fn check(conn: &Connection) -> rusqlite::Result<Vec<Violation>> {
    let mut violations = Vec::new();
    for &edge in EDGES {
        if let Some(violation) = check_edge(conn, edge, None)? {
            violations.push(violation);
        }
    }
    Ok(violations)
}

pub(super) fn assert_native_blob(
    conn: &Connection,
    blob: i64,
    language: Language,
    cancellation: &crate::CancellationToken,
) -> super::Result<()> {
    for &edge in EDGES {
        if cancellation.is_cancelled() {
            return Err(super::StoreError::cancelled(
                "native resolution reference validation was cancelled",
            ));
        }
        if edge.native_language == Some(language) {
            let violation = check_edge(conn, edge, Some(blob))?;
            assert!(violation.is_none(), "{violation:?}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_missing_registry_write_site() {
        let conn = brokk_bifrost_core::cache_db::test_connection_through_migration(
            brokk_bifrost_core::cache_db::cache_db_schema_version(),
        );
        // The caller normally publishes these rows as one complete bundle.
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(1,3,0,0),(1,4,0,0);
            INSERT INTO python_module_registry_writes VALUES(1,3,4,99,1);",
        )
        .unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_native_blob(&conn, 1, Language::Python, &crate::CancellationToken::new())
                .unwrap();
        }));
        assert!(
            panic.is_err(),
            "the release-mode native writer check must reject a missing site"
        );
        let violations = check(&conn).unwrap();
        assert!(
            violations.iter().any(
                |violation| violation.child == "python_module_registry_writes"
                    && violation.child_columns == ["blob_id", "value_reference"]
                    && violation.count == 1
            ),
            "{violations:?}"
        );
        conn.execute(
            "INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(1,99,0,0)",
            [],
        )
        .unwrap();
        assert!(check(&conn).unwrap().is_empty());
        assert_native_blob(&conn, 1, Language::Python, &crate::CancellationToken::new()).unwrap();
    }
}
